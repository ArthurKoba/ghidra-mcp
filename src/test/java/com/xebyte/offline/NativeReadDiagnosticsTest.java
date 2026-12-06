package com.xebyte.offline;

import com.xebyte.core.ProgramProvider;
import com.xebyte.core.ProgramScriptService;
import com.xebyte.core.Response;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

/** A word-addressed data space must retain its identity and never invent bytes. */
public class NativeReadDiagnosticsTest {
    private final Program program = mock(Program.class);
    private final AddressFactory factory = mock(AddressFactory.class);
    private final AddressSpace dm = mock(AddressSpace.class);
    private final Address address = mock(Address.class);
    private final Memory memory = mock(Memory.class);
    private final MemoryBlock block = mock(MemoryBlock.class);
    private final AddressSetView initialized = mock(AddressSetView.class);
    private ProgramScriptService service;

    @Before public void setup() throws Exception {
        ProgramProvider provider = mock(ProgramProvider.class);
        when(provider.getProgram("synthetic")).thenReturn(program);
        when(program.getAddressFactory()).thenReturn(factory);
        when(program.getMemory()).thenReturn(memory);
        when(factory.getAddressSpace("DM")).thenReturn(dm);
        when(factory.getAddress("DM:0050")).thenReturn(address);
        when(factory.getAddressSpaces()).thenReturn(new AddressSpace[]{dm});
        when(dm.getName()).thenReturn("DM");
        when(dm.getAddressableUnitSize()).thenReturn(2);
        when(dm.getAddress(anyString())).thenReturn(address);
        when(dm.getAddress(anyLong())).thenReturn(address);
        when(address.getAddressSpace()).thenReturn(dm);
        when(address.toString(false)).thenReturn("0050");
        when(memory.getBlock(address)).thenReturn(block);
        when(block.getName()).thenReturn("SYNTHETIC_DM");
        when(memory.getAllInitializedAddressSet()).thenReturn(initialized);
        when(memory.getBytes(eq(address), any(byte[].class))).thenThrow(new MemoryAccessException("native read unavailable"));
        service = new ProgramScriptService(provider, new NoopThreadingStrategy());
    }

    @Test public void uninitializedWordAddressHasActionableDiagnostic() throws Exception {
        String response = service.readMemory("DM:0050",16,"synthetic").toJson();
        assertTrue(response,response.contains("DM:0050"));
        assertTrue(response,response.contains("SYNTHETIC_DM"));
        assertTrue(response,response.contains("no initialized bytes"));
        assertTrue(response,response.contains("original data source"));
        assertFalse(response,response.contains("\"hex\""));
        verify(memory).getBytes(eq(address),any(byte[].class));
    }

    @Test public void unmappedAddressIsDistinguished() {
        when(memory.getBlock(address)).thenReturn(null);
        String response=service.readMemory("DM:0050",16,"synthetic").toJson();
        assertTrue(response,response.contains("no native block"));
    }

    @Test public void mappedInitializedAddressDoesNotClaimUninitialized() {
        when(initialized.contains(address)).thenReturn(true);
        String response=service.readMemory("DM:0050",16,"synthetic").toJson();
        assertTrue(response,response.contains("native read unavailable"));
        assertFalse(response,response.contains("no initialized bytes"));
    }

    @Test public void initializedWordAddressReturnsOnlyActualBytes() throws Exception {
        AddressSpace pm = mock(AddressSpace.class);
        when(pm.getType()).thenReturn(AddressSpace.TYPE_CODE);
        when(dm.getType()).thenReturn(AddressSpace.TYPE_RAM);
        when(factory.getAddressSpaces()).thenReturn(new AddressSpace[]{pm,dm});
        when(address.toString()).thenReturn("DM:0050");
        doAnswer(call -> {
            byte[] buffer=call.getArgument(1);
            buffer[0]=(byte)0xab; buffer[1]=0x12;
            return 2;
        }).when(memory).getBytes(eq(address),any(byte[].class));
        String response=service.readMemory("DM:0050",16,"synthetic").toJson();
        var result=com.xebyte.core.JsonHelper.parseJson(response);
        assertEquals("DM",result.get("address_space"));
        assertEquals("DM:0050",result.get("address_full"));
        assertEquals(2,((Number)result.get("length")).intValue());
        assertEquals("ab12",result.get("hex"));
        var bytes=(java.util.List<?>)result.get("data");
        assertEquals(2,bytes.size());
        assertEquals(171,((Number)bytes.get(0)).intValue());
        assertEquals(18,((Number)bytes.get(1)).intValue());
    }

    @Test public void invalidLengthsDoNotReadNativeBytes() throws Exception {
        for (int length : new int[]{0,-1,16*1024*1024+1}) {
            String result=service.readMemory("DM:0050",length,"synthetic").toJson();
            assertTrue(result,result.contains("length must be between"));
        }
        verify(memory,never()).getBytes(eq(address),any(byte[].class));
    }

    @Test public void invalidAddressAndMissingProgramAreExplicit() throws Exception {
        String invalid=service.readMemory("",16,"synthetic").toJson();
        assertTrue(invalid,invalid.contains("Address parameter is required"));
        String missing=service.readMemory("DM:0050",16,"unknown-program").toJson();
        assertTrue(missing,missing.contains("Program not found"));
        verify(memory,never()).getBytes(eq(address),any(byte[].class));
    }

    @Test public void emptyNativeReadIsNotSuccess() throws Exception {
        doReturn(0).when(memory).getBytes(eq(address),any(byte[].class));
        Response response=service.readMemory("DM:0050",16,"synthetic");
        assertTrue(response.toJson(),response.toJson().contains("no initialized bytes"));
    }
}
