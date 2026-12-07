package org.example;

import org.cloudsimplus.hosts.Host;
import org.cloudsimplus.vms.Vm;

import java.util.Comparator;
import java.util.List;

/**
 * PSSF-LEAST — Previous Selected Server First, LEAST variant.
 * (Han et al., cited as [15] in Sane et al. 2024, described in Section II)
 *
 * If the VM's owner already has a VM in the datacenter, the new VM is placed
 * on that SAME host (dedicated host per user). Otherwise, the new VM goes to
 * the suitable host with the FEWEST currently hosted VMs (LEAST algorithm).
 */
public class PssfLeastAllocationPolicy {

    public static Host findHost(SecureVm vm, List<Host> hostList) {
        List<Host> suitable = hostList.stream()
                .filter(h -> h.isSuitableForVm(vm))
                .toList();

        if (suitable.isEmpty()) {
            return Host.NULL;
        }

        // Does this owner already have a VM on some suitable host?
        for (Host host : suitable) {
            for (Vm hostedVm : host.getVmList()) {
                if (hostedVm instanceof SecureVm secVm && secVm.getOwnerId() == vm.getOwnerId()) {
                    return host; // dedicated host for this user
                }
            }
        }

        // New user: LEAST algorithm -- fewest VMs among suitable hosts
        return suitable.stream()
                .min(Comparator.comparingInt(h -> h.getVmList().size()))
                .orElse(Host.NULL);
    }
}