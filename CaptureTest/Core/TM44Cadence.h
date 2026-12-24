#ifndef TM44_CADENCE_H
#define TM44_CADENCE_H
#include <stdint.h>
typedef struct { int count, bad_gaps, large_gaps, longest, valid_windows; double fps; } TM44CadenceMetrics;
int tm44_cadence_metrics(const int64_t *,int,TM44CadenceMetrics *);
#endif
