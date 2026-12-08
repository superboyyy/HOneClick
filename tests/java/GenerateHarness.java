package com.aiden.honoroneclick;

import java.nio.file.Files;
import java.nio.file.Path;

/** Standalone harness: run the production boot.img profile generator. */
public final class GenerateHarness {
    public static void main(String[] args) throws Exception {
        byte[] image = Files.readAllBytes(Path.of(args[0]));
        KernelProfileGenerator.Result result = KernelProfileGenerator.generate(image);
        System.out.println("kernel=" + result.kernel);
        System.out.println("base=0x" + Long.toHexString(result.relativeBase));
        System.out.println("timer=0x" + Long.toHexString(result.timerLink));
        System.out.println("cred=0x" + Long.toHexString(result.credLink));
        System.out.println("slide_low=0x" + Long.toHexString(result.slideSiteLow));
        System.out.println("kitimer_size=" + result.kitimerSize);
        System.out.println("kitimer_node=" + result.kitimerNode);
        System.out.println("task_cred=" + result.taskCred);
        System.out.println("cred_size=" + result.credSize);
        System.out.println("cred_uid=" + result.credUid);
        System.out.println("cred_security=" + result.credSecurity);
        System.out.println("cred_user=" + result.credUser);
        System.out.println("cred_user_ns=" + result.credUserNs);
        System.out.println("cred_ucounts=" + result.credUcounts);
        System.out.println("cred_groups=" + result.credGroups);
        System.out.println("symbols=" + result.kallsymsCount);
    }
}
