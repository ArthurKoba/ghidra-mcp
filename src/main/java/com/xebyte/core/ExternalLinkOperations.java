package com.xebyte.core;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Library;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.ExternalReference;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;

/** Explicit native associations and references, never inferred runtime behavior. */
final class ExternalLinkOperations {
    private ExternalLinkOperations() {}

    private static void idle(Program p) {
        if (p.isClosed() || AutoAnalysisManager.getAnalysisManager(p).isAnalyzing())
            throw new IllegalArgumentException("Open idle program required");
    }

    private static String libraryName(String name) {
        if (name == null || name.isBlank() || name.length() > 256 || Library.UNKNOWN.equals(name) ||
                name.chars().anyMatch(c -> Character.isWhitespace(c) || Character.isISOControl(c)))
            throw new IllegalArgumentException("Explicit native library name required");
        return name;
    }

    private static String path(Program p) {
        return p.getDomainFile().getPathname();
    }

    private static void pair(Program p, Program target) {
        idle(p); idle(target);
        var project=p.getDomainFile().getProjectLocator();
        if (project==null || !project.equals(target.getDomainFile().getProjectLocator()))
            throw new IllegalArgumentException("Programs must belong to the same project");
        if (p == target || path(p).equals(path(target)))
            throw new IllegalArgumentException("Distinct project programs required");
    }

    private static String currentPath(Program p,String library) {
        return Objects.toString(p.getExternalManager().getExternalLibraryPath(library),"");
    }

    static Map<String,Object> bindings(Program p) {
        var manager=p.getExternalManager();
        var names=manager.getExternalLibraryNames();
        Arrays.sort(names);
        var rows=new ArrayList<Map<String,Object>>();
        for(var name:names)
            rows.add(JsonHelper.mapOf("library",name,"target_path",currentPath(p,name)));
        return JsonHelper.mapOf("success",true,"program",path(p),"bindings",rows);
    }

    static Map<String,Object> bind(Program p,Program target,String name,String expected,boolean clear) throws Exception {
        pair(p,target);
        String library=libraryName(name);
        String before=currentPath(p,library), after=clear?"":path(target);
        var manager=p.getExternalManager();
        // The native descriptor may omit an empty optional string.
        if (!before.equals(Objects.toString(expected,"")) && !before.equals(after))
            throw new IllegalArgumentException("External library association changed");
        if(clear && !before.isEmpty() && !before.equals(path(target)))
            throw new IllegalArgumentException("Clear must select the associated target program");
        if(!before.equals(after)) manager.setExternalPath(library,clear?null:after,true);
        if(!currentPath(p,library).equals(after))
            throw new IllegalStateException("Native association readback failed");
        return JsonHelper.mapOf("success",true,"program",path(p),"library",library,
            "target_path",after,"changed",!before.equals(after),"association_origin","explicit_request");
    }

    private static Address address(Program p,String text) {
        Address a=ServiceUtils.parseAddress(p,text);
        if(a==null)throw new IllegalArgumentException("Invalid native address");
        return a;
    }

    private static Map<String,Object> describe(Program p,ExternalReference ref) {
        var location=ref.getExternalLocation();
        Address a=location.getAddress();
        return JsonHelper.mapOf("from_address",ref.getFromAddress().toString(true),
            "external_address",ref.getToAddress().toString(true),"operand_index",ref.getOperandIndex(),
            "library",ref.getLibraryName(),"label",ref.getLabel(),
            "target_path",currentPath(p,ref.getLibraryName()),
            "target_address",a==null?null:a.toString(true),
            "ref_type",ref.getReferenceType().getName(),"source_type",ref.getSource().toString());
    }

    static Map<String,Object> read(Program p,String from) {
        Address a=address(p,from);
        var rows=new ArrayList<Map<String,Object>>();
        for(var r:p.getReferenceManager().getReferencesFrom(a))
            if(r instanceof ExternalReference ref)rows.add(describe(p,ref));
        return JsonHelper.mapOf("success",true,"program",path(p),"references",rows);
    }

    static Map<String,Object> add(Program p,Program target,String name,String from,String to,int operand,String type) throws Exception {
        pair(p,target);
        String library=libraryName(name);
        if(!currentPath(p,library).equals(path(target)))
            throw new IllegalArgumentException("Bind the native library to the exact target first");
        Address source=address(p,from),destination=address(target,to);
        var code=p.getListing().getCodeUnitAt(source);
        if(code==null || operand < -1 || operand>=code.getNumOperands() ||
                !target.getMemory().contains(destination))
            throw new IllegalArgumentException("Defined source unit, valid operand and mapped target required");
        boolean call="COMPUTED_CALL".equals(type);
        if(!call && !"DATA".equals(type))throw new IllegalArgumentException("Use DATA or COMPUTED_CALL");
        var function=target.getFunctionManager().getFunctionAt(destination);
        if(call && (p.getListing().getInstructionAt(source)==null ||
                !p.getListing().getInstructionAt(source).getFlowType().isCall() ||
                !p.getListing().getInstructionAt(source).getFlowType().isComputed() ||
                function==null || function.isExternal() ||
                !p.getLanguageID().equals(target.getLanguageID()) ||
                !p.getCompilerSpec().getCompilerSpecID().equals(target.getCompilerSpec().getCompilerSpecID())))
            throw new IllegalArgumentException("Call reference requires a native computed-call instruction and matching target language/compiler");
        var space=p.getAddressFactory().getAddressSpace(destination.getAddressSpace().getName());
        if(space==null || !space.isMemorySpace() || !destination.isMemoryAddress())
            throw new IllegalArgumentException("Target address space cannot be represented natively");
        Address externalTarget=space.getAddress(destination.getOffset());
        var manager=p.getReferenceManager();
        RefType refType=call?RefType.COMPUTED_CALL:RefType.DATA;
        var refs=manager.getReferencesFrom(source,operand);
        if(refs.length!=0) {
            if(refs.length==1 && refs[0] instanceof ExternalReference existing &&
                existing.getSource()==SourceType.USER_DEFINED && existing.getReferenceType().equals(refType) &&
                library.equals(existing.getLibraryName()) && externalTarget.equals(existing.getExternalLocation().getAddress()))
                return JsonHelper.mapOf("success",true,"changed",false,"reference",describe(p,existing));
            throw new IllegalArgumentException("Operand already has a reference; existing evidence preserved");
        }
        // Ghidra owns external locations. Reuse an exact existing location,
        // or add an address-only location; do not rename a symbol or infer ABI.
        var ext=p.getExternalManager();
        var matching=ext.getExternalLocations(externalTarget);
        ghidra.program.model.symbol.ExternalLocation location=null;
        while(matching.hasNext()) {
            var next=matching.next();
            if(!library.equals(next.getLibraryName()))continue;
            if(location!=null || (call && !next.isFunction()))
                throw new IllegalArgumentException("Ambiguous or incompatible native external location");
            location=next;
        }
        if(location==null)location=call
            ?ext.addExtFunction(library,null,externalTarget,SourceType.USER_DEFINED)
            :ext.addExtLocation(library,null,externalTarget,SourceType.USER_DEFINED);
        var ref=manager.addExternalReference(source,operand,location,SourceType.USER_DEFINED,refType);
        if(!(ref instanceof ExternalReference written) ||
                manager.getReference(source,ref.getToAddress(),operand)==null)
            throw new IllegalStateException("Native external reference readback failed");
        return JsonHelper.mapOf("success",true,"changed",true,"reference",describe(p,written));
    }

    static Map<String,Object> remove(Program p,String from,String external,int operand) {
        idle(p);
        Address source=address(p,from),to=address(p,external);
        if(!to.isExternalAddress())throw new IllegalArgumentException("Exact external-space address required");
        var manager=p.getReferenceManager();
        var ref=manager.getReference(source,to,operand);
        if(ref==null)return JsonHelper.mapOf("success",true,"removed",false);
        if(!(ref instanceof ExternalReference) || ref.getSource()!=SourceType.USER_DEFINED)
            throw new IllegalArgumentException("Only explicit USER_DEFINED external references may be removed");
        manager.delete(ref);
        if(manager.getReference(source,to,operand)!=null)
            throw new IllegalStateException("Native reference removal readback failed");
        return JsonHelper.mapOf("success",true,"removed",true);
    }
}
