package org.example;
import java.util.*;
import java.io.*;
import java.nio.file.*;
import java.util.zip.GZIPInputStream;
import java.nio.charset.StandardCharsets;

public class HaslaAzureTraceRunner {
    static final int HOSTS=30, CAP=8, SEEDS=30;
    enum Policy { SALAEC_ADAPTED, SALAEC_B_ADAPTED, SPALAEC_ADAPTED, LIFETIME, FIXED_CONFIDENCE, FEEDBACK }
    record Job(int id,int owner,int security,int start,int end,int predicted,boolean attacker) {}
    record Result(double energy,double variance,double acceptance,double exposure,double coverage,double confidence) {}
    record Trace(String vm,String subscription,int start,int end) {}
    static final int DAYS=30, SAMPLE=480;
    static List<List<Trace>> readTrace(Path path)throws IOException {
        List<List<Trace>> samples=new ArrayList<>(); Random[] rng=new Random[DAYS]; long[] counts=new long[DAYS];
        for(int i=0;i<DAYS;i++){samples.add(new ArrayList<>());rng[i]=new Random(84000L+i);}
        long rows=0,excluded=0;
        try(var reader=new BufferedReader(new InputStreamReader(new GZIPInputStream(Files.newInputStream(path)),StandardCharsets.UTF_8))){
            String line; while((line=reader.readLine())!=null){rows++;String[] c=line.split(",",-1);if(c.length!=11)throw new IOException("Unexpected column count at row "+rows);
                long start=Long.parseLong(c[3]),end=Long.parseLong(c[4]);
                // Exclude boundary-censored and invalid records conservatively.
                if(start<=0||end>=2591400||end<=start||start%60!=0||end%60!=0){excluded++;continue;}
                int day=(int)(start/86400);if(day>=DAYS){excluded++;continue;}
                Trace tr=new Trace(c[0],c[1],(int)(start/60),(int)(end/60));var list=samples.get(day);long n=++counts[day];
                if(list.size()<SAMPLE)list.add(tr);else{long j=rng[day].nextLong(n);if(j<SAMPLE)list.set((int)j,tr);}
            }
        }
        System.out.println("Rows read: "+rows+", excluded: "+excluded);
        for(int i=0;i<DAYS;i++){System.out.println("Day "+i+": eligible="+counts[i]+", sampled="+samples.get(i).size());if(samples.get(i).size()<SAMPLE)throw new IOException("Insufficient eligible rows on day "+i);Collections.shuffle(samples.get(i),new Random(94000L+i));}
        return samples;
    }
    static List<Job> workload(List<Trace> traces,int n,int scenario,int day){
        Random r=new Random(20261204L+day);List<Job> jobs=new ArrayList<>();Map<String,Integer> owners=new HashMap<>();Set<String> ids=new HashSet<>();
        for(int i=0;i<n;i++){Trace tr=traces.get(i);if(!ids.add(tr.vm))throw new IllegalArgumentException("Duplicate VM ID in sample");int owner=owners.computeIfAbsent(tr.subscription,k->owners.size()+1);int start=tr.start-day*1440,duration=tr.end-tr.start;
            double bound=switch(scenario){case 0->0;case 1->.25;case 2->.5;default->start<480?.1:start<960?.5:.2;};
            int pred=Math.max(1,(int)Math.round(duration*(1+bound*(2*r.nextDouble()-1))));
            jobs.add(new Job(i,owner,r.nextInt(11),start,start+duration,pred,i%5==0));
        }
        jobs.sort(Comparator.comparingInt(Job::start).thenComparingInt(Job::id));return jobs;
    }
    static boolean risky(Job a,Job b){return a.owner!=b.owner&&Math.abs(a.security-b.security)>=4;}
    static Result run(List<Job> jobs,Policy p,int scenario){
        List<List<Job>> hosts=new ArrayList<>();for(int i=0;i<HOSTS;i++)hosts.add(new ArrayList<>());
        int end=jobs.stream().mapToInt(Job::end).max().orElse(0), next=0, accepted=0, minutes=0;
        double error=.25, energy=0, variance=0; Set<Integer> exposed=new HashSet<>(), covered=new HashSet<>();int attackers=0,legit=0;
        for(int t=0;t<=end;){
            for(var h:hosts){var it=h.iterator();while(it.hasNext()){Job j=it.next();if(j.end<=t){error=.8*error+.2*Math.min(1,Math.abs(j.predicted-(j.end-j.start))/(double)(j.end-j.start));it.remove();}}}
            while(next<jobs.size()&&jobs.get(next).start==t){
                Job j=jobs.get(next++);int active=0,total=0;for(var h:hosts){if(!h.isEmpty())active++;total+=h.size();}
                double load=active==0?0:total/(double)(active*CAP); int best=-1;double min=Double.POSITIVE_INFINITY;
                for(int i=0;i<HOSTS;i++){var h=hosts.get(i);if(h.size()>=CAP||h.stream().anyMatch(k->risky(j,k)))continue;
                    double score=(h.isEmpty()?100:0)+(CAP-h.size())*.1;
                    // Strict-security adaptations, not exact reproductions of the IEEE policies.
                    // Balance threshold N=6, distinct from physical capacity 8.
                    if(p==Policy.SALAEC_ADAPTED) score=-h.size();
                    else if(p==Policy.SALAEC_B_ADAPTED) score=h.size()<6?-h.size():100+h.size();
                    else if(p==Policy.SPALAEC_ADAPTED) score=(h.size()<6?0:100)+(h.isEmpty()?20:0)+h.size();
                    else if(!h.isEmpty()){double gap=0;for(Job k:h)gap+=Math.abs(t+j.predicted-(k.start+k.predicted));gap/=h.size();
                        if(p==Policy.LIFETIME)score+=.03*gap;else{
                            double confidence=switch(p){case FIXED_CONFIDENCE->.75;case FEEDBACK->1-error;default->0;};
                            double u=(h.size()+1.0)/CAP;score+=.03*confidence*gap+(load>.75?2:.5)*u*u+1-u;
                        }
                    }
                    if(score<min){min=score;best=i;}
                }
                if(best>=0){var h=hosts.get(best);for(Job k:h)if(j.attacker!=k.attacker&&risky(j,k)){exposed.add(j.attacker?j.id:k.id);covered.add(j.attacker?k.id:j.id);}h.add(j);accepted++;if(j.attacker)attackers++;else legit++;}
            }
            int nextTime=next<jobs.size()?jobs.get(next).start:end+1;
            for(var h:hosts)for(Job j:h)nextTime=Math.min(nextTime,j.end);
            int dt=nextTime-t; if(dt<=0)throw new IllegalStateException("Nonpositive interval");
            int active=0,total=0;for(var h:hosts)if(!h.isEmpty()){active++;total+=h.size();energy+=dt*250*(.7+.3*h.size()/CAP)/60;}
            if(active>0){double mean=total/(double)(active*CAP),v=0;for(var h:hosts)if(!h.isEmpty())v+=Math.pow(h.size()/(double)CAP-mean,2);variance+=dt*v/active;minutes+=dt;}
            t=nextTime;
        }
        return new Result(energy,variance/Math.max(1,minutes),accepted/(double)jobs.size(),exposed.size()/(double)Math.max(1,attackers),covered.size()/(double)Math.max(1,legit),1-error);
    }
    public static void main(String[] args)throws IOException{
        Path input=Path.of(args.length>0?args[0]:"C:\\Users\\veera\\Downloads\\trace_data_vmtable_vmtable.csv.gz");
        var samples=readTrace(input);
        Path out=Path.of("hasla_azure_results");Files.createDirectories(out);
        try(PrintWriter raw=new PrintWriter(Files.newBufferedWriter(out.resolve("trials.csv")));PrintWriter summary=new PrintWriter(Files.newBufferedWriter(out.resolve("summary.csv")));PrintWriter paired=new PrintWriter(Files.newBufferedWriter(out.resolve("paired.csv")))){
            paired.println("workload,scenario,baseline,candidate,mean_energy_saving_Wh,descriptive_CI95_low,descriptive_CI95_high,mean_acceptance_difference");
            raw.println("workload,scenario,day,policy,energy_Wh,variance,acceptance,exposure,coverage,final_confidence");
            String header="workload,scenario,policy,mean_energy_Wh,mean_variance,mean_acceptance,mean_exposure,mean_coverage,paired_energy_saving_vs_salaec_Wh,descriptive_CI95_low,descriptive_CI95_high";summary.println(header);System.out.println(header);
            for(int n:new int[]{240,360,480})for(int s=0;s<4;s++){
                Result[][] results=new Result[Policy.values().length][SEEDS];
                for(int k=0;k<SEEDS;k++){var jobs=workload(samples.get(k),n,s,k);for(Policy p:Policy.values()){Result r=run(jobs,p,s);results[p.ordinal()][k]=r;raw.printf(Locale.ROOT,"%d,%d,%d,%s,%.6f,%.8f,%.8f,%.8f,%.8f,%.8f%n",n,s,k,p,r.energy,r.variance,r.acceptance,r.exposure,r.coverage,r.confidence);}}
                for(Policy p:Policy.values()){double e=0,v=0,a=0,x=0,c=0,d=0;double[] diff=new double[SEEDS];for(int k=0;k<SEEDS;k++){Result r=results[p.ordinal()][k];e+=r.energy;v+=r.variance;a+=r.acceptance;x+=r.exposure;c+=r.coverage;diff[k]=results[0][k].energy-r.energy;d+=diff[k];}d/=SEEDS;double ss=0;for(double z:diff)ss+=(z-d)*(z-d);double ci=2.04523*Math.sqrt(ss/(SEEDS-1)/SEEDS);String line=String.format(Locale.ROOT,"%d,%d,%s,%.3f,%.8f,%.8f,%.8f,%.8f,%.3f,%.3f,%.3f",n,s,p,e/SEEDS,v/SEEDS,a/SEEDS,x/SEEDS,c/SEEDS,d,d-ci,d+ci);summary.println(line);System.out.println(line);}
                for(Policy candidate:new Policy[]{Policy.FEEDBACK})for(Policy base:Policy.values()){
                    if(base==candidate)continue; double[] d=new double[SEEDS];double mean=0,acc=0;
                    for(int k=0;k<SEEDS;k++){Result b=results[base.ordinal()][k],c=results[candidate.ordinal()][k];d[k]=b.energy-c.energy;mean+=d[k];acc+=c.acceptance-b.acceptance;}
                    mean/=SEEDS;double ss=0;for(double z:d)ss+=(z-mean)*(z-mean);double ci=2.04523*Math.sqrt(ss/(SEEDS-1)/SEEDS);
                    paired.printf(Locale.ROOT,"%d,%d,%s,%s,%.6f,%.6f,%.6f,%.8f%n",n,s,base,candidate,mean,mean-ci,mean+ci,acc/SEEDS);
                }
            }
        }
        System.out.println((3*4*SEEDS*Policy.values().length)+" trials completed. CSV files: "+out.toAbsolutePath());
    }
}
