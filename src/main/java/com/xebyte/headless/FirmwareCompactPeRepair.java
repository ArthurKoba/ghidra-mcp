package com.xebyte.headless;

import com.xebyte.core.JsonHelper;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.format.pe.PortableExecutable;
import ghidra.app.util.opinion.PeLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockType;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.task.TaskMonitor;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;

/** Narrow, opt-in recovery of the old native loader's discarded compact PE32
 * raw pointer. No block deletion, reimport, rebasing, overlay, or source edits.
 * This restores a verified copy of original FileBytes in the existing block;
 * it does not pretend the converted native block is a file-backed sub-block.
 */
final class FirmwareCompactPeRepair {
    private static final String KEY = "Briareus Compact PE Mapping Repair v1";
    private static final int MAX_FILE = 1 << 20;

    private static void require(boolean valid, String reason) {
        if (!valid) throw new IllegalArgumentException(reason);
    }

    private record BlockIdentity(String name, Address start, long size, boolean read,
            boolean write, boolean execute, String comment, String sourceName) {
        static BlockIdentity of(MemoryBlock b) {
            return new BlockIdentity(b.getName(), b.getStart(), b.getSize(), b.isRead(),
                b.isWrite(), b.isExecute(), b.getComment(), b.getSourceName());
        }
        boolean matches(MemoryBlock b) {
            return b != null && equals(of(b)) && b.getType() == MemoryBlockType.DEFAULT &&
                b.isLoaded() && !b.isOverlay() && !b.isExternalBlock() && !b.isMapped() &&
                !b.isVolatile() && !b.isArtificial();
        }
    }

    static final class Repair {
        private final BlockIdentity target;
        private final byte[] original;
        private final String evidence;
        private Repair(BlockIdentity target, byte[] original, String evidence) {
            this.target = target; this.original = original; this.evidence = evidence;
        }

        /** Called inside the owning program transaction, after exact source preflight. */
        void apply(Program p, TaskMonitor monitor) throws Exception {
            monitor.checkCancelled();
            var block = p.getMemory().getBlock(target.start());
            require(target.matches(block) && !block.isInitialized() &&
                p.getOptions(Program.PROGRAM_INFO).getString(KEY, null) == null,
                "Compact PE repair target changed after verification");
            verifyUndefined(p, block);
            MemoryBlock initialized = p.getMemory().convertToInitialized(block, (byte)0);
            if (!target.matches(initialized) || !initialized.isInitialized() ||
                    initialized.putBytes(target.start(), original) != original.length)
                throw new IllegalStateException("Native compact PE block conversion failed");
            p.getOptions(Program.PROGRAM_INFO).setBoolean(Program.ANALYZED_OPTION_NAME, false);
            p.getOptions(Program.PROGRAM_INFO).setString(KEY, evidence);
            verify(p);
            monitor.checkCancelled();
        }

        /** Verify both the bytes and the recorded limited recovery semantics. */
        void verify(Program p) throws Exception {
            var block = p.getMemory().getBlock(target.start());
            byte[] actual = new byte[original.length];
            if (!target.matches(block) || !block.isInitialized() ||
                    block.getBytes(target.start(), actual) != actual.length ||
                    !Arrays.equals(actual, original) || GhidraProgramUtilities.isAnalyzed(p) ||
                    !Objects.equals(evidence, p.getOptions(Program.PROGRAM_INFO).getString(KEY,null)))
                throw new IllegalStateException("Compact PE restored mapping readback differs");
        }
    }

    private static void verifyUndefined(Program p, MemoryBlock b) {
        var scope = new AddressSet(b.getStart(), b.getEnd());
        var listing = p.getListing();
        require(!listing.getInstructions(scope,true).hasNext() &&
            !listing.getDefinedData(scope,true).hasNext() &&
            listing.getInstructionContaining(b.getStart()) == null &&
            listing.getDefinedDataContaining(b.getStart()) == null &&
            !p.getFunctionManager().getFunctionsOverlapping(scope).hasNext(),
            "Compact PE block contains protected code or defined data");
    }

    /** Read-only plan. Reject every layout except a uniquely verified compact,
     * preferred-base IA32 PE with one entirely file-backed executable section
     * and no data directories/relocations. Existing user-patched source bytes
     * are not accepted. The fixed native PE parser must agree with the header.
     */
    static Repair prepare(Program p, long size, String expectedSha, TaskMonitor monitor) throws Exception {
        require(p.hasExclusiveAccess() && PeLoader.PE_NAME.equals(p.getExecutableFormat()) &&
            "x86:LE:32:default".equals(p.getLanguageID().toString()) &&
            "windows".equals(p.getCompilerSpec().getCompilerSpecID().toString()),
            "Compact PE repair currently supports native IA32 Windows-ABI PE only");
        require(size >= 64 && size <= MAX_FILE, "Compact PE source outside repair bounds");
        var sources = p.getMemory().getAllFileBytes();
        require(sources.size() == 1 && sources.getFirst().getFileOffset() == 0 &&
            sources.getFirst().getSize() == size, "Compact PE requires one complete native FileBytes");
        byte[] file = new byte[(int)size], modified = new byte[(int)size];
        var source = sources.getFirst();
        require(source.getOriginalBytes(0,file) == file.length &&
            source.getModifiedBytes(0,modified) == modified.length && Arrays.equals(file,modified) &&
            expectedSha.equals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(file))) &&
            expectedSha.equalsIgnoreCase(p.getExecutableSHA256()), "Compact PE source identity or bytes differ");
        monitor.checkCancelled();
        var b = ByteBuffer.wrap(file).order(ByteOrder.LITTLE_ENDIAN);
        int nt = b.getInt(60);
        require(b.getShort(0) == 0x5a4d && nt >= 64 && nt <= file.length-24-224-40 &&
            b.getInt(nt) == 0x4550 && Short.toUnsignedInt(b.getShort(nt+4)) == 0x14c &&
            Short.toUnsignedInt(b.getShort(nt+6)) == 1 &&
            Short.toUnsignedInt(b.getShort(nt+20)) == 224, "Unsupported compact PE header shape");
        int o=nt+24, s=o+224;
        require(b.getShort(o) == 0x10b && Integer.toUnsignedLong(b.getInt(o+92)) <= 16,
            "Unsupported compact PE optional header");
        for (int i=0;i<16;i++) require(b.getLong(o+96+8*i)==0,
            "Compact PE repair does not infer import, relocation or data directory mappings");
        int alignment=b.getInt(o+36), raw=b.getInt(s+20), length=b.getInt(s+16);
        int virtualSize=b.getInt(s+8), flags=b.getInt(s+36), entryRva=b.getInt(o+16);
        long headers=Integer.toUnsignedLong(b.getInt(o+60)), imageSize=Integer.toUnsignedLong(b.getInt(o+56));
        require(alignment>0 && alignment<0x200 && (alignment&(alignment-1))==0 &&
            alignment==b.getInt(o+32) && raw>0 && raw<0x200 && raw==b.getInt(s+12) &&
            raw%alignment==0 && length>0 && length%alignment==0 && virtualSize>0 && virtualSize<=length &&
            headers>=s+40 && headers<=raw && (long)raw+length<=size && (long)raw+length<=imageSize &&
            entryRva>=raw && (long)entryRva<raw+(long)virtualSize && (flags&0x20000000)!=0 && (flags&0x80)==0,
            "Unverified compact PE executable section layout");
        String sectionName;
        try (var provider=new ByteArrayProvider(file)) {
            var pe=new PortableExecutable(provider,PortableExecutable.SectionLayout.FILE,false,false);
            var sections=pe.getNTHeader().getFileHeader().getSectionHeaders();
            require(sections.length==1 && sections[0].getPointerToRawData()==raw &&
                sections[0].getSizeOfRawData()==length && sections[0].getVirtualAddress()==raw &&
                sections[0].getVirtualSize()==length, "Fixed native compact PE parser required");
            sectionName=sections[0].getReadableName();
        }
        require(p.getImageBase().getAddressSpace().equals(p.getAddressFactory().getDefaultAddressSpace()) &&
            p.getImageBase().getOffset()==Integer.toUnsignedLong(b.getInt(o+28)),
            "Compact PE image base differs from native preferred base");
        var start=p.getImageBase().addNoWrap(raw);
        var entry=p.getImageBase().addNoWrap(entryRva);
        var memory=p.getMemory();
        var block=memory.getBlock(start);
        var header=memory.getBlock(p.getImageBase());
        require(memory.getBlocks().length==2 && block!=null && header!=null &&
            sectionName.equals(block.getName()) && start.equals(block.getStart()) && block.getSize()==length &&
            !block.isInitialized() && block.isExecute() && block.isRead()==((flags&0x40000000)!=0) &&
            block.isWrite()==((flags&0x80000000)!=0) && BlockIdentity.of(block).matches(block) &&
            PeLoader.HEADERS.equals(header.getName()) && header.getStart().equals(p.getImageBase()) &&
            header.isInitialized() && !header.isExecute() && header.getSize()==headers &&
            BlockIdentity.of(header).matches(header) && p.getSymbolTable().isExternalEntryPoint(entry) &&
            !p.getRelocationTable().getRelocations().hasNext(), "Existing compact PE native block geometry or entry differs");
        byte[] headerBytes=new byte[(int)headers];
        require(header.getBytes(header.getStart(),headerBytes)==headerBytes.length &&
            Arrays.equals(headerBytes,Arrays.copyOf(file,(int)headers)), "Existing compact PE header bytes differ");
        require(p.getOptions(Program.PROGRAM_INFO).getString(KEY,null)==null,
            "Existing compact PE repair evidence conflicts with missing mapping");
        verifyUndefined(p,block);
        byte[] original=Arrays.copyOfRange(file,raw,raw+length);
        String evidence=JsonHelper.toJson(JsonHelper.mapOf("schema",1,"source_sha256",expectedSha,
            "file_offset",raw,"rva",raw,"size_bytes",length,"mapped_base",p.getImageBase().toString(),
            "section",sectionName,"restored_bytes_sha256",HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(original)),
            "mapping","verified_original_file_bytes_copy"));
        monitor.checkCancelled();
        return new Repair(BlockIdentity.of(block),original,evidence);
    }
    private FirmwareCompactPeRepair() {}
}
