// Exercise the compact-PE parser and actual loader, not merely patch presence.
import ghidra.GhidraApplicationLayout;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.format.pe.PortableExecutable;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.util.task.TaskMonitor;
import java.io.File;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.function.Consumer;

public class CompactPeSmoke extends GhidraScript {
    private static final int OPTIONAL = 0x98, SECTION = 0x178, RAW = 0x1a0;

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static ByteBuffer littleEndian(byte[] bytes) {
        return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
    }

    // Synthetic PE32 EFI image with equal 32-byte file/section alignment.
    // The entire header table ends at the raw section start, below 0x200.
    private static byte[] compact() {
        byte[] bytes = new byte[RAW + 0x20];
        var b = littleEndian(bytes);
        b.put(0, (byte)'M').put(1, (byte)'Z').putInt(0x3c, 0x80);
        b.position(0x80);
        b.putInt(0x4550).putShort((short)0x14c).putShort((short)1);
        b.putInt(0).putInt(0).putInt(0).putShort((short)0xe0).putShort((short)0x102);
        int o = b.position();
        require(o == OPTIONAL, "Unexpected fixture header");
        b.putShort(o, (short)0x10b).putInt(o+4, 0x20).putInt(o+16, RAW).putInt(o+20, RAW);
        b.putInt(o+28, 0x400000).putInt(o+32, 0x20).putInt(o+36, 0x20);
        b.putShort(o+40, (short)6).putShort(o+48, (short)1);
        b.putInt(o+56, bytes.length).putInt(o+60, RAW).putShort(o+68, (short)11);
        b.putInt(o+72, 0x100000).putInt(o+76, 0x1000);
        b.putInt(o+80, 0x100000).putInt(o+84, 0x1000).putInt(o+92, 16);
        b.position(SECTION);
        b.put(new byte[]{'.','t','e','x','t',0,0,0});
        b.putInt(3).putInt(RAW).putInt(0x20).putInt(RAW).putInt(0).putInt(0);
        b.putShort((short)0).putShort((short)0).putInt(0x60000020);
        b.put(RAW, (byte)0xc3);
        return bytes;
    }

    private static int rawPointer(byte[] bytes) throws Exception {
        try (var provider = new ByteArrayProvider(bytes)) {
            var pe = new PortableExecutable(provider, PortableExecutable.SectionLayout.FILE, false, false);
            return pe.getNTHeader().getFileHeader().getSectionHeaders()[0].getPointerToRawData();
        }
    }

    private static void rejects(String label, Consumer<ByteBuffer> change) throws Exception {
        byte[] bytes = compact();
        change.accept(littleEndian(bytes));
        require(rawPointer(bytes) == 0, "Accepted invalid compact section: " + label);
    }

    private static void verify() throws Exception {
        byte[] bytes = compact();
        require(rawPointer(bytes) == RAW, "Compact raw pointer was discarded");
        rejects("zero pointer", b -> b.putInt(SECTION+20, 0));
        rejects("header overlap", b -> b.putInt(SECTION+12, RAW-0x20).putInt(SECTION+20, RAW-0x20));
        rejects("misaligned pointer", b -> b.putInt(SECTION+12, RAW+1).putInt(SECTION+20, RAW+1));
        rejects("different alignments", b -> b.putInt(OPTIONAL+32, 0x1000));
        rejects("different RVA", b -> b.putInt(SECTION+12, RAW+0x20));
        rejects("beyond file", b -> b.putInt(SECTION+16, 0x40));
        rejects("beyond image", b -> b.putInt(OPTIONAL+56, RAW+1));
        rejects("uninitialized flag", b -> b.putInt(SECTION+36, 0x60000080));
        byte[] normal = Arrays.copyOf(bytes, 0x400);
        littleEndian(normal).putInt(OPTIONAL+32, 0x1000).putInt(OPTIONAL+36, 0x200)
            .putInt(OPTIONAL+56, 0x2000).putInt(OPTIONAL+60, 0x200)
            .putInt(SECTION+12, 0x1000).putInt(SECTION+16, 0x200).putInt(SECTION+20, 0x200);
        require(rawPointer(normal) == 0x200, "Normal PE raw pointer changed");

        var builder = ProgramLoader.builder().source(bytes).name("compact-pe-smoke")
            .loaders(loader -> loader.getClass().getName().equals("ghidra.app.util.opinion.PeLoader"))
            .monitor(TaskMonitor.DUMMY);
        builder.addLoaderArg("-loader-linkExistingProjectLibraries", "false");
        builder.addLoaderArg("-loader-loadLibraries", "false");
        try (var results = builder.load()) {
            require(results.size() == 1, "Expected one native program");
            var program = results.getPrimaryDomainObject();
            var entry = program.getImageBase().addNoWrap(RAW);
            var block = program.getMemory().getBlock(entry);
            require(block != null && block.isInitialized() && block.isExecute() && !block.isOverlay(),
                "Compact PE native entry is not in initialized executable memory");
            require(program.getMemory().getByte(entry) == (byte)0xc3, "Wrong mapped entry bytes");
            require(program.getSymbolTable().isExternalEntryPoint(entry), "Native entry not registered");
            require(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
                .equalsIgnoreCase(program.getExecutableSHA256()), "Native source identity changed");
        }
    }

    @Override public void run() throws Exception {
        verify();
        println("COMPACT_PE_SMOKE_PASS");
    }

    public static void main(String[] args) throws Exception {
        var config = new HeadlessGhidraApplicationConfiguration();
        config.setInitializeLogging(false);
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])), config);
        verify();
        System.out.println("COMPACT_PE_SMOKE_PASS");
    }
}
