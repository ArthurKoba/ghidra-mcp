package com.xebyte.core;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Conservative recovery of already-decoded direct-call targets. Does not
 * guess from arbitrary pointer values, computed calls, padding or gaps.
 */
final class DirectCallRecovery {
    private static final long MAX_SCANNED_INSTRUCTIONS = 1_000_000;
    private static final long MAX_BODY_ADDRESSES = 65_536;
    private static final int MAX_CANDIDATES = 512;
    private static final int MAX_PASSES = 8;

    private record Candidates(Map<Address, Address> targets, long scanned, boolean bounded) {}

    static Map<String, Object> run(Program program, boolean dryRun,
                                   int maxCandidates, int maxPasses) throws Exception {
        if (maxCandidates < 1 || maxCandidates > MAX_CANDIDATES ||
                maxPasses < 1 || maxPasses > MAX_PASSES) {
            throw new IllegalArgumentException("Invalid direct-call recovery bounds");
        }
        FunctionManager manager = program.getFunctionManager();
        List<Map<String, Object>> results = new ArrayList<>();
        long scanned = 0;
        int created = 0;
        int passes = 0;
        boolean bounded = false;
        boolean converged = false;
        for (int pass = 0; pass < maxPasses; pass++) {
            passes++;
            Candidates candidates = candidates(program, maxCandidates, MAX_SCANNED_INSTRUCTIONS - scanned);
            scanned += candidates.scanned();
            bounded |= candidates.bounded();
            int passCreated = 0;
            for (var entry : candidates.targets().entrySet()) {
                Address target = entry.getKey();
                if (manager.getFunctionContaining(target) != null) continue;
                if (created >= maxCandidates) {
                    bounded = true;
                    break;
                }
                AddressSetView body = CreateFunctionCmd.getFunctionBody(TaskMonitor.DUMMY, program, target);
                String reason = rejectBody(program, target, body);
                if (reason != null) {
                    results.add(record(program, target, entry.getValue(), "rejected", reason));
                    continue;
                }
                if (dryRun) {
                    results.add(record(program, target, entry.getValue(), "candidate", "decoded direct call"));
                } else {
                    Function function = manager.createFunction(null, target, body, SourceType.ANALYSIS);
                    if (function == null || !function.getEntryPoint().equals(target)) {
                        throw new IllegalStateException("Function creation not verified at " + target);
                    }
                    passCreated++;
                    created++;
                    results.add(record(program, target, entry.getValue(), "created", "decoded direct call"));
                }
            }
            if (dryRun || passCreated == 0) {
                converged = !bounded && !dryRun;
                break;
            }
            if (bounded || created >= maxCandidates || scanned >= MAX_SCANNED_INSTRUCTIONS || pass + 1 == maxPasses) {
                bounded = true;
                break;
            }
        }
        return JsonHelper.mapOf("success", true, "program", program.getName(),
                "dry_run", dryRun, "created", created, "passes", passes,
                "scanned_instructions", scanned, "bounded", bounded,
                "converged", converged, "evidence_kind", "decoded_direct_call",
                "results", results);
    }

    private static Candidates candidates(Program program, int maxCandidates, long budget) {
        Map<Address, Address> targets = new TreeMap<>();
        long scanned = 0;
        for (Function function : program.getFunctionManager().getFunctions(true)) {
            InstructionIterator instructions = program.getListing().getInstructions(function.getBody(), true);
            while (instructions.hasNext()) {
                if (scanned >= budget) return new Candidates(targets, scanned, true);
                Instruction instruction = instructions.next();
                scanned++;
                if (!instruction.getFlowType().isCall() || instruction.getFlowType().isComputed()
                        || instruction.getFlowOverride() != FlowOverride.NONE) continue;
                for (Address target : instruction.getFlows()) {
                    if (!eligible(program, target) || targets.containsKey(target)) continue;
                    if (targets.size() >= maxCandidates) return new Candidates(targets, scanned, true);
                    targets.put(target, instruction.getAddress());
                }
            }
        }
        return new Candidates(targets, scanned, false);
    }

    private static boolean eligible(Program program, Address target) {
        MemoryBlock block = program.getMemory().getBlock(target);
        return block != null && block.isExecute() && block.isInitialized() && !block.isExternalBlock()
                && program.getListing().getInstructionAt(target) != null
                && program.getFunctionManager().getFunctionContaining(target) == null;
    }

    private static String rejectBody(Program program, Address target, AddressSetView body) {
        if (!eligible(program, target)) return "target no longer eligible";
        if (body == null || !body.contains(target) || body.getNumAddresses() > MAX_BODY_ADDRESSES) {
            return "invalid or excessive native function body";
        }
        AddressSet executable = new AddressSet(program.getMemory().getExecuteSet());
        AddressSetView initialized = program.getMemory().getLoadedAndInitializedAddressSet();
        if (!executable.contains(body) || !initialized.contains(body)) return "body outside initialized executable memory";
        if (program.getFunctionManager().getFunctionsOverlapping(body).hasNext()) return "overlap with existing function";
        return null;
    }

    private static Map<String, Object> record(Program program, Address target, Address caller,
                                               String state, String reason) {
        Map<String, Object> result = ServiceUtils.addressToJson(target, program);
        // addressToJson may return an immutable implementation; copy before mutation.
        result = new java.util.LinkedHashMap<>(result);
        result.put("caller", caller.toString());
        result.put("state", state);
        result.put("reason", reason);
        return result;
    }

    private DirectCallRecovery() {}
}
