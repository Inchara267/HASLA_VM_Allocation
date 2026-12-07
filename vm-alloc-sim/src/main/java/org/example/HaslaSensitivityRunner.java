package org.example;
import java.util.*;
import java.io.*;
import java.nio.file.*;

public class HaslaSensitivityRunner {
    static final int HOSTS=30, CAP=8, SEEDS=30;
    enum Policy { BEST_FIT, LIFETIME, ORIGINAL_ORACLE, FIXED_CONFIDENCE, FEEDBACK, NO_LIFETIME, SALAEC_ADAPTED, SALAEC_B_ADAPTED, SPALAEC_ADAPTED, COMPLETION, COMPLETION_FIXED }
    record Job(int id,int owner,int security,int start,int end,int predicted,boolean attacker) {}
    record Result(double energy,double variance,double acceptance,double exposure,double coverage,double confidence) {}
    static List<Job> workload(int n,int scenario,long seed){
        Random r=new Random(seed); List<Job> jobs=new ArrayList<>();
        for(int i=0;i<n;i++){
            boolean a=i%5==0; int owner=a?999:1+r.nextInt(50), start=r.nextInt(180), duration=25+r.nextInt(100);
            double bound=switch(scenario){case 0->0;case 1->.25;case 2->.5;default->start<60?.1:start<120?.5:.2;};
            int pred=Math.max(1,(int)Math.round(duration*(1+bound*(2*r.nextDouble()-1))));
            jobs.add(new Job(i,owner,r.nextInt(11),start,start+duration,pred,a));
        }
        jobs.sort(Comparator.comparingInt(Job::start).thenComparingInt(Job::id));return jobs;
    }
    static boolean risky(Job a,Job b,int threshold){return a.owner!=b.owner&&Math.abs(a.security-b.security)>=threshold;}
    static Result run(List<Job> jobs,Policy p,int scenario,double alpha,int threshold){
        List<List<Job>> hosts=new ArrayList<>();for(int i=0;i<HOSTS;i++)hosts.add(new ArrayList<>());
        int end=jobs.stream().mapToInt(Job::end).max().orElse(0), next=0, accepted=0, minutes=0;
        double error=.25, energy=0, variance=0; Set<Integer> exposed=new HashSet<>(), covered=new HashSet<>();int attackers=0,legit=0;
        for(int t=0;t<=end;t++){
            for(var h:hosts){var it=h.iterator();while(it.hasNext()){Job j=it.next();if(j.end<=t){error=(1-alpha)*error+alpha*Math.min(1,Math.abs(j.predicted-(j.end-j.start))/(double)(j.end-j.start));it.remove();}}}
            while(next<jobs.size()&&jobs.get(next).start==t){
                Job j=jobs.get(next++);int active=0,total=0;for(var h:hosts){if(!h.isEmpty())active++;total+=h.size();}
                double load=active==0?0:total/(double)(active*CAP); int best=-1;double min=Double.POSITIVE_INFINITY;
                for(int i=0;i<HOSTS;i++){var h=hosts.get(i);if(h.size()>=CAP||h.stream().anyMatch(k->risky(j,k,threshold)))continue;
                    double score=(h.isEmpty()?100:0)+(CAP-h.size())*.1;
                    // Strict-security adaptations, not exact reproductions of the IEEE policies.
                    // Balance threshold N=6, distinct from physical capacity 8.
                    if(p==Policy.SALAEC_ADAPTED) score=-h.size();
                    else if(p==Policy.SALAEC_B_ADAPTED) score=h.size()<6?-h.size():100+h.size();
                    else if(p==Policy.SPALAEC_ADAPTED) score=(h.size()<6?0:100)+(h.isEmpty()?20:0)+h.size();
                    else if(p==Policy.COMPLETION||p==Policy.COMPLETION_FIXED){
                        double confidence=p==Policy.COMPLETION?1-error:.75;
                        int latest=t;
                        for(Job k:h) latest=Math.max(latest,k.start+k.predicted);
                        double extension=Math.max(0,t+j.predicted-latest);
                        double u=(h.size()+1.0)/CAP;
                        // Estimated marginal idle energy, in Wh, plus load penalty.
                        score=confidence*175*extension/60.0+(1-confidence)*(h.isEmpty()?175*j.predicted/60.0:0)+(load>.75?2:.5)*u*u+1-u;
                    }
                    else if(!h.isEmpty()&&p!=Policy.BEST_FIT){double gap=0;for(Job k:h)gap+=Math.abs(t+j.predicted-(k.start+k.predicted));gap/=h.size();
                        if(p==Policy.LIFETIME)score+=.03*gap;else{
                            double confidence=switch(p){case ORIGINAL_ORACLE->1-(scenario==0?0:scenario==1?.25:scenario==2?.5:t<60?.1:t<120?.5:.2);case FIXED_CONFIDENCE->.75;case FEEDBACK->1-error;default->0;};
                            double u=(h.size()+1.0)/CAP;score+=.03*confidence*gap+(load>.75?2:.5)*u*u+1-u;
                        }
                    }
                    if(score<min){min=score;best=i;}
                }
                if(best>=0){var h=hosts.get(best);for(Job k:h)if(j.attacker!=k.attacker&&risky(j,k,4)){exposed.add(j.attacker?j.id:k.id);covered.add(j.attacker?k.id:j.id);}h.add(j);accepted++;if(j.attacker)attackers++;else legit++;}
            }
            int active=0,total=0;for(var h:hosts)if(!h.isEmpty()){active++;total+=h.size();energy+=250*(.7+.3*h.size()/CAP)/60;}
            if(active>0){double mean=total/(double)(active*CAP),v=0;for(var h:hosts)if(!h.isEmpty())v+=Math.pow(h.size()/(double)CAP-mean,2);variance+=v/active;minutes++;}
        }
        return new Result(energy,variance/Math.max(1,minutes),accepted/(double)jobs.size(),exposed.size()/(double)Math.max(1,attackers),covered.size()/(double)Math.max(1,legit),1-error);
    }
    public static void main(String[] args)throws IOException{
        Path out=Path.of("hasla_sensitivity_results");Files.createDirectories(out);
        double[] rates={0,.05,.10,.20,.30,.50};
        try(PrintWriter raw=new PrintWriter(Files.newBufferedWriter(out.resolve("trials.csv")));PrintWriter summary=new PrintWriter(Files.newBufferedWriter(out.resolve("summary.csv")))){
            raw.println("experiment,workload,scenario,seed,alpha,threshold,energy_Wh,variance,acceptance,exposure_at_threshold4,coverage_at_threshold4,final_confidence");
            String header="experiment,workload,scenario,alpha,threshold,mean_energy_Wh,mean_variance,mean_acceptance,mean_exposure_at_threshold4,mean_coverage_at_threshold4,mean_final_confidence,energy_saving_vs_control_Wh,CI95_low,CI95_high";
            summary.println(header);System.out.println(header);int count=0;
            for(String exp:new String[]{"feedback","security"})for(int n:new int[]{240,360,480})for(int scenario=0;scenario<4;scenario++){
                int configs=exp.equals("feedback")?rates.length:3;
                Result[][] results=new Result[configs][SEEDS];
                for(int k=0;k<SEEDS;k++){
                    var jobs=workload(n,scenario,20261205L+k);
                    for(int c=0;c<configs;c++){
                        double alpha=exp.equals("feedback")?rates[c]:.20;
                        int threshold=exp.equals("feedback")?4:4+c;
                        Result r=run(jobs,Policy.FEEDBACK,scenario,alpha,threshold);results[c][k]=r;count++;
                        raw.printf(Locale.ROOT,"%s,%d,%d,%d,%.2f,%d,%.6f,%.8f,%.8f,%.8f,%.8f,%.8f%n",exp,n,scenario,k,alpha,threshold,r.energy,r.variance,r.acceptance,r.exposure,r.coverage,r.confidence);
                    }
                }
                for(int c=0;c<configs;c++){
                    double alpha=exp.equals("feedback")?rates[c]:.20;int threshold=exp.equals("feedback")?4:4+c;
                    double e=0,v=0,a=0,x=0,y=0,f=0,d=0;double[] diff=new double[SEEDS];
                    for(int k=0;k<SEEDS;k++){Result r=results[c][k];e+=r.energy;v+=r.variance;a+=r.acceptance;x+=r.exposure;y+=r.coverage;f+=r.confidence;diff[k]=results[0][k].energy-r.energy;d+=diff[k];}
                    d/=SEEDS;double ss=0;for(double z:diff)ss+=(z-d)*(z-d);double ci=2.04523*Math.sqrt(ss/(SEEDS-1)/SEEDS);
                    String line=String.format(Locale.ROOT,"%s,%d,%d,%.2f,%d,%.6f,%.8f,%.8f,%.8f,%.8f,%.8f,%.6f,%.6f,%.6f",exp,n,scenario,alpha,threshold,e/SEEDS,v/SEEDS,a/SEEDS,x/SEEDS,y/SEEDS,f/SEEDS,d,d-ci,d+ci);
                    summary.println(line);System.out.println(line);
                }
            }
            System.out.println(count+" trials completed. CSV files: "+out.toAbsolutePath());
        }
    }
}
