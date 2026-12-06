package com.xebyte.core;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;

/** Existing native library-to-project bindings, not a symbol-name linker.
 * An exact imported symbol and exported entry may identify a static binding.
 * No inferred library mapping, ABI equivalence, or CALL XREF is manufactured.
 */
final class NativeImportBindings {
    private static final int MAX_ITEMS = 250_000;
    private static final int MAX_RELATIONS = 4096;
    record Binding(Address source, Map<String, Object> edge) {}

    static List<String> targetPaths(Program program) {
        var manager = program.getExternalManager();
        var paths = new TreeSet<String>();
        for (String library : manager.getExternalLibraryNames()) {
            String path = manager.getExternalLibraryPath(library);
            if (path != null && path.startsWith("/") && path.length() <= 1024) {
                paths.add(path);
            }
            if (paths.size() > 512) throw new IllegalArgumentException("Native import target bound exceeded");
        }
        return List.copyOf(paths);
    }

    private static final class Budget {
        private final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        private int count;
        void step() {
            if (++count > MAX_ITEMS || System.nanoTime() - deadline >= 0)
                throw new IllegalArgumentException("Native import binding inventory incomplete");
        }
    }

    static List<Binding> collect(Program source, Program target) {
        if (!source.getLanguageID().equals(target.getLanguageID())
                || !source.getCompilerSpec().getCompilerSpecID().equals(target.getCompilerSpec().getCompilerSpecID()))
            return List.of();
        String path = target.getDomainFile().getPathname();
        var manager = source.getExternalManager();
        var libraries = new ArrayList<String>();
        Budget budget = new Budget();
        for (String library : manager.getExternalLibraryNames()) {
            budget.step();
            if (path.equals(manager.getExternalLibraryPath(library))) libraries.add(library);
        }
        if (libraries.isEmpty()) return List.of();

        // Only registered native entry points with an actual local function.
        // An imported label, ambiguous alias, or ordinary same-named function
        // does not establish an export.
        Map<String, TreeSet<Address>> exports = new HashMap<>();
        var entries = target.getSymbolTable().getExternalEntryPointIterator();
        while (entries.hasNext()) {
            budget.step();
            Address entry = entries.next();
            var function = target.getFunctionManager().getFunctionAt(entry);
            if (function == null || function.isExternal()) continue;
            var block = target.getMemory().getBlock(entry);
            if (block == null || !block.isInitialized() || !block.isExecute()) continue;
            for (var symbol : target.getSymbolTable().getSymbols(entry)) {
                budget.step();
                if (symbol.getSource() != SourceType.DEFAULT)
                    exports.computeIfAbsent(symbol.getName(), k -> new TreeSet<>()).add(entry);
            }
        }
        libraries.sort(String::compareTo);
        List<Binding> result = new ArrayList<>();
        for (String library : libraries) {
            var locations = manager.getExternalLocations(library);
            while (locations.hasNext()) {
                budget.step();
                var location = locations.next();
                if (!location.isFunction() || location.getSource() == SourceType.DEFAULT) continue;
                String name = location.getOriginalImportedName();
                if (name == null || name.isBlank()) name = location.getLabel();
                var matches = exports.get(name);
                if (matches == null || matches.size() != 1) continue;
                Address entry = matches.first();
                Address expected = location.getAddress();
                if (expected != null && (!expected.getAddressSpace().getName().equals(entry.getAddressSpace().getName())
                        || expected.getOffset() != entry.getOffset())) continue;
                Address external = location.getExternalSpaceAddress();
                if (external == null) continue;
                var targetAddress = new java.util.LinkedHashMap<>(ServiceUtils.addressToJson(entry, target));
                targetAddress.put("address_space", entry.getAddressSpace().getName());
                if (entry.getAddressSpace().equals(target.getImageBase().getAddressSpace())
                        && entry.compareTo(target.getImageBase()) >= 0)
                    targetAddress.put("rva", Long.toUnsignedString(entry.subtract(target.getImageBase()),16));
                if (result.size() >= MAX_RELATIONS) throw new IllegalArgumentException("Native import binding bound exceeded");
                result.add(new Binding(external, JsonHelper.mapOf("kind","native_import_binding",
                        "source",ServiceUtils.addressToJson(external,source),"target",targetAddress,
                        "library",library,"library_project_path",path,"imported_name",name,
                        "abi_verified",false,"evidence_kind","explicit_native_library_binding")));
            }
        }
        result.sort(java.util.Comparator.comparing(Binding::source)
                .thenComparing(b -> JsonHelper.toJson(b.edge())));
        return result;
    }
    private NativeImportBindings() {}
}
