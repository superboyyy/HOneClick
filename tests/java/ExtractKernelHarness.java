package com.aiden.honoroneclick;

import java.nio.file.Files;
import java.nio.file.Path;

/** Standalone harness: exercise the production boot image extractor. */
public final class ExtractKernelHarness {
    public static void main(String[] args) throws Exception {
        byte[] boot = Files.readAllBytes(Path.of(args[0]));
        byte[] kernel = KernelProfileGenerator.extractKernel(boot);
        Files.write(Path.of(args[1]), kernel);
    }
}
