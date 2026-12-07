package org.example;

import org.cloudsimplus.schedulers.cloudlet.CloudletSchedulerTimeShared;
import org.cloudsimplus.vms.VmSimple;

public class SecureVm extends VmSimple {

    private int ownerId;          // which user/account this VM belongs to
    private int securityLevel;    // random 0..10, as in the paper
    private double launchDelay;   // δ: when this VM was launched (0..100)
    private int expectedEndTime = Integer.MAX_VALUE;
    private boolean attacker;     // true if this VM belongs to the "attacker" role in this run

    public SecureVm(long mips, long pes, int ownerId, int securityLevel) {
        super(mips, pes);
        this.ownerId = ownerId;
        this.securityLevel = securityLevel;
        this.setCloudletScheduler(new CloudletSchedulerTimeShared());
    }

    public int getOwnerId() {
        return ownerId;
    }

    public int getSecurityLevel() {
        return securityLevel;
    }

    // Potential Loss PL(vm) — paper doesn't define the exact mapping,
    // we use PL = securityLevel directly (documented assumption).
    public double getPotentialLoss() {
        return securityLevel;
    }

    public double getLaunchDelay() {
        return launchDelay;
    }

    public void setLaunchDelay(double launchDelay) {
        this.launchDelay = launchDelay;
    }

    public int getExpectedEndTime() { return expectedEndTime; }

    public void setExpectedEndTime(int endTime) { this.expectedEndTime = endTime; }

    public boolean isAttacker() {
        return attacker;
    }

    public void setAttacker(boolean attacker) {
        this.attacker = attacker;
    }
}