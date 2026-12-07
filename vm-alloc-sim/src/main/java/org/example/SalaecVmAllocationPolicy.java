package org.example;

import org.cloudsimplus.allocationpolicies.VmAllocationPolicyAbstract;
import org.cloudsimplus.hosts.Host;
import org.cloudsimplus.vms.Vm;

import java.util.List;
import java.util.Optional;

/**
 * Bridges SalaecAllocationPolicy into CloudSim Plus's VmAllocationPolicy
 * interface, so the simulator's broker calls SALAEC automatically whenever
 * a new VM needs to be placed on a host.
 */
public class SalaecVmAllocationPolicy extends VmAllocationPolicyAbstract {

    @Override
    protected Optional<Host> defaultFindHostForVm(Vm vm) {
        if (!(vm instanceof SecureVm secureVm)) {
            // Fallback for any non-SecureVm (shouldn't normally happen in this project)
            return getHostList().stream().filter(h -> h.isSuitableForVm(vm)).findFirst();
        }

        List<Host> hostList = getHostList();
        Host chosen = SalaecAllocationPolicy.findSecureHost(secureVm, hostList);

        if (chosen == null || chosen == Host.NULL) {
            return Optional.empty();
        }
        return Optional.of(chosen);
    }
}