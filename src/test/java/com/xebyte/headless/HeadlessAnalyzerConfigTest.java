package com.xebyte.headless;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.xebyte.core.ThreadingStrategy;
import ghidra.program.model.listing.Program;
import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class HeadlessAnalyzerConfigTest {
    private static final String PROGRAM = "/fixture.elf";
    private static final String ANALYZER = "Reference";
    private HeadlessProgramProvider provider;
    private HeadlessEndpointHandler handler;
    private Program program;

    @Before
    public void setUp() {
        provider = mock(HeadlessProgramProvider.class);
        program = mock(Program.class);
        when(provider.resolveProgram(PROGRAM)).thenReturn(program);
        handler = new HeadlessEndpointHandler(provider, mock(ThreadingStrategy.class));
    }

    private JsonObject configure(String name, Boolean enabled) {
        return JsonParser.parseString(handler.configureAnalyzer(PROGRAM, name, enabled))
                .getAsJsonObject();
    }

    @Test
    public void rejectedAnalyzerConfigurationMustNotReportSuccess() {
        when(provider.configureAnalyzer(program, ANALYZER, false)).thenReturn(false);
        JsonObject result = configure(ANALYZER, false);
        assertTrue("native rejection must be visible to caller: " + result, result.has("error"));
        assertFalse("rejection must not report success", result.has("success")
                && result.get("success").getAsBoolean());
        verify(provider).configureAnalyzer(program, ANALYZER, false);
    }

    @Test
    public void confirmedAnalyzerConfigurationReportsSuccess() {
        when(provider.configureAnalyzer(program, ANALYZER, true)).thenReturn(true);
        JsonObject result = configure(ANALYZER, true);
        assertTrue(result.get("success").getAsBoolean());
        assertEquals(ANALYZER, result.get("analyzer").getAsString());
        assertFalse(result.has("error"));
        verify(provider).configureAnalyzer(program, ANALYZER, true);
    }
}
