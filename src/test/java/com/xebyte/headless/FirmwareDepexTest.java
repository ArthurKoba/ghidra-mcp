package com.xebyte.headless;

import java.util.HexFormat;
import org.junit.Test;
import static org.junit.Assert.*;

public class FirmwareDepexTest {
    private static final String GUID = "78563412341234121234123456789abc";
    private static byte[] bytes(String hex) { return HexFormat.of().parseHex(hex); }
    @Test public void parsesMixedEndianGuidAndPostfixWithoutInferringExecution() {
        var expression = FirmwareDepex.parse(bytes("02" + GUID + "06040508"), FirmwareDepex.Phase.PEI);
        assertEquals("predicate", expression.form());
        assertEquals("12345678-1234-1234-1234-123456789abc", expression.instructions().get(0).guid());
        assertEquals("ppi", expression.instructions().get(0).guidKind());
        assertEquals("OR", expression.instructions().get(2).opcode());
        assertEquals("NOT", expression.instructions().get(3).opcode());
        assertEquals(20, expression.instructions().get(4).offset());
    }
    @Test public void distinguishesOrderingAndScheduleOnRequest() {
        var before = FirmwareDepex.parse(bytes("00" + GUID + "08"), FirmwareDepex.Phase.DXE);
        assertEquals("ordering", before.form());
        assertEquals("ffs_file", before.instructions().get(0).guidKind());
        assertTrue(FirmwareDepex.parse(bytes("090608"), FirmwareDepex.Phase.DXE).scheduleOnRequest());
    }
    @Test public void malformedAndPhaseInvalidExpressionsFailClosed() {
        for (String bad : new String[]{"", "02", "06", "0308", "060608", "060806", "ff08", "060908"}) {
            assertThrows(bad, IllegalArgumentException.class, () -> FirmwareDepex.parse(bytes(bad), FirmwareDepex.Phase.DXE));
        }
        assertThrows(IllegalArgumentException.class, () -> FirmwareDepex.parse(bytes("00" + GUID + "08"), FirmwareDepex.Phase.PEI));
        assertThrows(IllegalArgumentException.class, () -> FirmwareDepex.parse(bytes("090608"), FirmwareDepex.Phase.MM));
    }
}
