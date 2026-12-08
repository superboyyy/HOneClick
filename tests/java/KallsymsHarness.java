package com.aiden.honoroneclick;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/** Standalone harness: parse a synthetic Image with the production parser. */
public final class KallsymsHarness {
    public static void main(String[] args) throws Exception {
        byte[] image = Files.readAllBytes(Path.of(args[0]));
        KallsymsFinder.Result result = KallsymsFinder.find(image, message ->
                System.err.println("[find] " + message));
        if (result == null) {
            System.err.println("NOT_FOUND");
            System.exit(1);
        }
        System.out.println("BASE=0x" + Long.toHexString(result.relativeBase));
        System.out.println("COUNT=" + result.numSyms);
        for (Map.Entry<String, Long> entry : result.symbols.entrySet()) {
            System.out.println(Long.toUnsignedString(entry.getValue(), 16)
                    + " " + entry.getKey());
        }
    }
}
