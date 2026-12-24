#include "CaptureWindow.h"
int tm_capture_first_window(const int64_t *p,int n,TMCaptureWindow *out){
    TM44CadenceMetrics m;
    if(!out || !tm44_cadence_metrics(p,n,&m) || m.valid_windows==0)return 0;
    int l=-1,r=0,bad[8192]={0};
    for(int i=1;i<n;i++)bad[i]=bad[i-1]+(p[i]-p[i-1]<2250||p[i]-p[i-1]>2750);
    for(int i=0;i<n;i++){
        while(l+1<n && p[l+1]<=p[i]-135000)l++;
        while(r<n && p[r]<p[i]+15000)r++;
        if(l>=0 && r<n && i-l==54 && r-l==60 && bad[r]==bad[l]){
            *out=(TMCaptureWindow){l,i,r-1,r,p[i]-135000,p[i]+15000};return 1;
        }
    }
    return 0;
}
