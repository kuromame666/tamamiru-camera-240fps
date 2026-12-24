#ifndef CAPTURE_WINDOW_H
#define CAPTURE_WINDOW_H
#include "TM44Cadence.h"
typedef struct { int first, anchor, last, end_boundary; int64_t requested_start, requested_end; } TMCaptureWindow;
int tm_capture_first_window(const int64_t *p,int n,TMCaptureWindow *out);
#endif
