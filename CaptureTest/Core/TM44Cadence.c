#include "TM44Cadence.h"
#include <limits.h>
int tm44_cadence_metrics(const int64_t *p,int n,TM44CadenceMetrics *o) {
 if(!p||!o||n<2||n>8192)return 0;
 *o=(TM44CadenceMetrics){0};o->count=n;
 if(p[0]<INT64_MIN+135000||p[n-1]>INT64_MAX-15000||
    p[n-1]<=p[0]||((uint64_t)p[n-1]-(uint64_t)p[0])>72000000)return 0;
 int run=1,left=-1,right=0,last_bad=-1,bad[8192]={0};o->longest=1;
 for(int i=1;i<n;i++){
   if(p[i]<=p[i-1] || p[i]<p[0] || p[i]>p[n-1])return 0;
   int64_t d=p[i]-p[i-1];
   if(d<2250||d>2750){o->bad_gaps++;run=1;last_bad=i;}else run++;
   if(d>=4750)o->large_gaps++;
   if(run>o->longest)o->longest=run;
   bad[i]=last_bad+1;
 }
 for(int i=0;i<n;i++){
   while(left+1<n && p[left+1]<=p[i]-135000)left++;
   while(right<n && p[right]<p[i]+15000)right++;
   if(left>=0&&right<n&&i-left==54&&right-left==60&&bad[right]==bad[left])o->valid_windows++;
 }
 o->fps=(double)(n-1)*600000.0/(double)(p[n-1]-p[0]);return 1;
}
