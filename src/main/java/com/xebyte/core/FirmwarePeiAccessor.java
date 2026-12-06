package com.xebyte.core;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.SourceType;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;

/**
 * Adapter-only proof of a restricted IA32 PEI Services accessor.
 * PI 1.8A volume I, 5.4.1 defines the pointer stored before the IDT.
 * Use decoded native instructions and bounded symbolic stack/return dataflow,
 * not function names, module addresses, byte signatures or live CPU state.
 * SIDT has an explicit architectural six-byte memory result: some native
 * high-pcode forms lose its base field. No execution or SLEIGH changes.
 */
final class FirmwarePeiAccessor {
    private static final String PEI="/PiPeiCis.h/EFI_PEI_SERVICES";
    private static final Set<String> INSTRUCTIONS=Set.of("PUSH","POP","MOV","LEA","SUB","ADD","LEAVE","SIDT","RET","NOP");
    private enum Kind { STACK, SAVED_EBP, RETURN_ADDRESS, IDT_BASE, PEI_POINTER, CONSTANT }
    private record Value(Kind kind,long offset) {}
    private record Key(Address address,int size) {}
    private record Candidate(Function function,String codeSha) {}
    record Result(boolean bounded,int created,int typed,int blocked,int eligible,List<Map<String,Object>> evidence) {}

    private static final Value SAVED_EBP=new Value(Kind.SAVED_EBP,0),
        RETURN_ADDRESS=new Value(Kind.RETURN_ADDRESS,0), PEI_POINTER=new Value(Kind.PEI_POINTER,0);
    private static Value stack(long offset) {return new Value(Kind.STACK,offset);}

    private static final class Proof {
        final Program program;
        final Address eax,esp,ebp;
        final Set<Address> registers=new HashSet<>(),flags=new HashSet<>();
        final Map<Key,Value> values=new HashMap<>();
        final Map<Long,Value> memory=new HashMap<>();
        int sidtCount,returns;
        Proof(Program p) {
            program=p;
            eax=register("EAX");esp=register("ESP");ebp=register("EBP");
            for(String name:List.of("EAX","ECX","EDX","ESP","EBP","EIP")) registers.add(register(name));
            for(String name:List.of("CF","PF","AF","ZF","SF","OF")) flags.add(register(name));
            values.put(new Key(esp,4),stack(0));values.put(new Key(ebp,4),SAVED_EBP);
            memory.put(0L,RETURN_ADDRESS);
        }
        Address register(String name) {
            var r=program.getLanguage().getRegister(name);
            if(r==null) throw new IllegalArgumentException("Required IA32 register unavailable");
            return r.getAddress();
        }
        Value read(Varnode v) {
            if(v==null || v.getSize()!=4)return null;
            if(v.isConstant())return new Value(Kind.CONSTANT,(int)v.getOffset());
            return values.get(new Key(v.getAddress(),v.getSize()));
        }
        boolean put(Varnode v,Value value) {
            if(v==null)return false;
            if(v.isRegister()) {
                if(flags.contains(v.getAddress()) && v.getSize()==1)return true;
                if(v.getSize()!=4 || !registers.contains(v.getAddress()))return false;
            } else if(!v.isUnique())return false;
            if(v.getSize()!=4) return v.isUnique();
            if(value==null)values.remove(new Key(v.getAddress(),v.getSize()));
            else values.put(new Key(v.getAddress(),v.getSize()),value);
            return true;
        }
        Value add(Value a,Value b,boolean subtract) {
            if(a==null || b==null || b.kind()!=Kind.CONSTANT)return null;
            if(a.kind()!=Kind.STACK && a.kind()!=Kind.IDT_BASE && a.kind()!=Kind.CONSTANT)return null;
            long offset=a.offset()+(subtract?-b.offset():b.offset());
            if(offset < -256 || offset > 256)return null;
            return new Value(a.kind(),offset);
        }
        boolean stackRange(Value a,int size) {
            var sp=values.get(new Key(esp,4));
            return a!=null && a.kind()==Kind.STACK && sp!=null && sp.kind()==Kind.STACK &&
                a.offset()>=sp.offset() && a.offset()>=-256 && a.offset()+size<=0;
        }
        boolean ram(PcodeOp op) {
            return op.getInput(0).isConstant() &&
                (int)op.getInput(0).getOffset()==program.getAddressFactory().getDefaultAddressSpace().getSpaceID();
        }
        void overwrite(long address,int size) {
            memory.keySet().removeIf(offset->offset<address+size && address<offset+4);
        }
        boolean step(Instruction instruction) throws Exception {
            values.keySet().removeIf(k->k.address().getAddressSpace().isUniqueSpace());
            String mnemonic=instruction.getMnemonicString().toUpperCase(java.util.Locale.ROOT);
            if(!INSTRUCTIONS.contains(mnemonic))return false;
            var ops=instruction.getPcode();
            if("SIDT".equals(mnemonic)) {
                // No operand/address-size or segment prefix on this restricted
                // IA32 case. Native decode, not bytes, supplies the operation.
                if((instruction.getBytes()[0]&255)!=0x0f)return false;
                if(++sidtCount!=1 || ops.length!=2 || ops[0].getOpcode()!=PcodeOp.CALLOTHER ||
                    ops[0].getNumInputs()!=1 || !ops[0].getInput(0).isConstant() ||
                    ops[1].getOpcode()!=PcodeOp.STORE || ops[1].getNumInputs()!=3 || !ram(ops[1]) ||
                    !ops[1].getInput(2).equals(ops[0].getOutput()))return false;
                var location=read(ops[1].getInput(1));
                if(!stackRange(location,6))return false;
                // The native decoder has identified SIDT. Model its
                // architectural base field, not a truncated high-pcode value.
                overwrite(location.offset(),6);
                memory.put(location.offset()+2,new Value(Kind.IDT_BASE,0));
                return true;
            }
            for(var op:ops) {
                var out=op.getOutput();
                switch(op.getOpcode()) {
                    case PcodeOp.COPY -> {if(!put(out,read(op.getInput(0))))return false;}
                    case PcodeOp.INT_ADD,PcodeOp.INT_SUB -> {
                        if(!put(out,add(read(op.getInput(0)),read(op.getInput(1)),op.getOpcode()==PcodeOp.INT_SUB)))return false;
                    }
                    case PcodeOp.LOAD -> {
                        if(!ram(op) || out==null || out.getSize()!=4)return false;
                        var a=read(op.getInput(1));Value result;
                        if(a!=null && a.kind()==Kind.STACK && (stackRange(a,4) || a.offset()==0))
                            result=memory.get(a.offset());
                        else if(a!=null && a.kind()==Kind.IDT_BASE && a.offset()==-4)result=PEI_POINTER;
                        else return false;
                        if(result==null || !put(out,result))return false;
                    }
                    case PcodeOp.STORE -> {
                        var a=read(op.getInput(1));var v=read(op.getInput(2));
                        if(!ram(op) || v==null || !stackRange(a,4))return false;
                        overwrite(a.offset(),4);memory.put(a.offset(),v);
                    }
                    // Ordinary arithmetic flag computations cannot affect
                    // the permitted straight-line full-width dataflow.
                    case PcodeOp.INT_LESS,PcodeOp.INT_SBORROW,PcodeOp.INT_SLESS,
                         PcodeOp.INT_EQUAL,PcodeOp.INT_AND,PcodeOp.POPCOUNT -> {
                        if(out==null || (out.isRegister() && !flags.contains(out.getAddress())) ||
                            !put(out,null))return false;
                    }
                    case PcodeOp.RETURN -> {
                        if(!"RET".equals(mnemonic) || ++returns!=1 ||
                            !RETURN_ADDRESS.equals(read(op.getInput(0))))return false;
                    }
                    default -> {return false;}
                }
            }
            var sp=values.get(new Key(esp,4));
            return sp!=null && sp.kind()==Kind.STACK && sp.offset()>=-256 && sp.offset()<=4;
        }
        boolean complete() {
            return sidtCount==1 && returns==1 && PEI_POINTER.equals(values.get(new Key(eax,4))) &&
                SAVED_EBP.equals(values.get(new Key(ebp,4))) && stack(4).equals(values.get(new Key(esp,4)));
        }
    }

    /** Package-local for native fixture coverage, including near misses. */
    static boolean proved(Function f) {
        Program p=f.getProgram();
        if(!"x86:LE:32:default".equals(p.getLanguageID().toString()) ||
            !"windows".equals(p.getCompilerSpec().getCompilerSpecID().toString()) ||
            f.isExternal() || f.isThunk() || f.getBody().getNumAddresses()>128)return false;
        try {
            var proof=new Proof(p);
            var iter=p.getListing().getInstructions(f.getBody(),true);
            Address next=f.getEntryPoint();
            int count=0;long bytes=0;
            while(iter.hasNext()) {
                var instruction=iter.next();
                if(++count>48 || !instruction.getAddress().equals(next) ||
                    !f.getBody().contains(instruction.getMinAddress(),instruction.getMaxAddress()))return false;
                var block=p.getMemory().getBlock(instruction.getAddress());
                if(block==null || !block.isInitialized() || !block.isExecute() || block.isOverlay() ||
                    !block.contains(instruction.getMaxAddress()))return false;
                if(!proof.step(instruction))return false;
                bytes+=instruction.getLength();
                if(proof.returns>0) {
                    return !iter.hasNext() && bytes==f.getBody().getNumAddresses() &&
                        instruction.getFlowType().isTerminal() && proof.complete();
                }
                next=instruction.getFallThrough();
                if(next==null || instruction.getFlowType().isCall() || instruction.getFlowType().isJump() ||
                    !next.equals(instruction.getMaxAddress().addNoWrap(1)))return false;
            }
            return false;
        }catch(Exception e){return false;}
    }

    private static boolean compatible(Function f,DataType type) {
        var storage=f.getReturn().getVariableStorage().getVarnodes();
        return !f.hasCustomVariableStorage() && !f.hasVarArgs() && f.getParameterCount()==0 &&
            "__cdecl".equals(f.getCallingConventionName()) && type.isEquivalent(f.getReturnType()) &&
            storage.length==1 && storage[0].getSize()==4 &&
            storage[0].getAddress().equals(f.getProgram().getLanguage().getRegister("EAX").getAddress());
    }

    private static boolean eligible(Function f) {
        var source=f.getSignatureSource();var result=f.getReturn();
        return (source==SourceType.DEFAULT || source==SourceType.ANALYSIS) &&
            (result.getSource()==SourceType.DEFAULT || result.getSource()==SourceType.ANALYSIS) &&
            result.getComment()==null && !f.hasCustomVariableStorage() && !f.hasVarArgs() &&
            f.getParameterCount()==0 && Undefined.isUndefined(f.getReturnType()) &&
            f.getCallingConventionName()!=null &&
            java.util.Set.of("unknown","default","__cdecl","__stdcall").contains(f.getCallingConventionName());
    }

    static Result run(Program p,Map<?,?> entryEvidence,boolean verifyOnly) throws Exception {
        if(p.getDefaultPointerSize()!=4 || !Set.of("PEI","PEI_CORE").contains(entryEvidence.get("phase")))
            return new Result(false,0,0,0,0,List.of());
        DataType services=p.getDataTypeManager().getDataType(PEI);
        if(services==null)throw new IllegalStateException("Verified PEI Services type missing");
        DataType type=new PointerDataType(new PointerDataType(services,4,p.getDataTypeManager()),4,p.getDataTypeManager());
        var candidates=new TreeMap<Address,Candidate>();
        long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(8);int inspected=0;
        for(var f:p.getFunctionManager().getFunctions(true)) {
            if(++inspected>32768 || System.nanoTime()-deadline>=0 || candidates.size()>128)
                return new Result(true,0,0,0,0,List.of());
            if(!proved(f))continue;
            byte[] bytes=new byte[(int)f.getBody().getNumAddresses()];
            if(p.getMemory().getBytes(f.getEntryPoint(),bytes)!=bytes.length)
                throw new IllegalStateException("Verified native accessor bytes unavailable");
            String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
            candidates.put(f.getEntryPoint(),new Candidate(f,sha));
        }
        int created=0,typed=0,blocked=0,eligible=0;
        var evidence=new ArrayList<Map<String,Object>>();
        for(var c:candidates.values()) {
            var f=c.function();String state;
            if(compatible(f,type))state="typed";
            else if(!eligible(f))state="blocked";
            else if(verifyOnly)state="eligible";
            else {
                f.updateFunction("__cdecl",new ReturnParameterImpl(type,p),List.of(),
                    Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,false,SourceType.ANALYSIS);
                if(!compatible(f,type))throw new IllegalStateException("Verified PEI accessor signature readback failed");
                created++;state="typed";
            }
            switch(state){case "typed"->typed++;case "blocked"->blocked++;default->eligible++;}
            evidence.add(JsonHelper.mapOf("kind","native_pi_ia32_idtr_accessor","address",f.getEntryPoint().toString(),
                "address_space",f.getEntryPoint().getAddressSpace().getName(),"code_sha256",c.codeSha(),
                "type",type.getPathName(),"calling_convention","__cdecl","state",state));
        }
        return new Result(false,created,typed,blocked,eligible,evidence);
    }
    private FirmwarePeiAccessor() {}
}
