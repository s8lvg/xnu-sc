#ifndef SVP_H
#define SVP_H

#include <stdint.h>
#include <sys/sysctl.h>

typedef struct {
  uint64_t zval_comp;
  uint64_t nzval_comp;
  uint64_t zval_decomp;
  uint64_t nzval_decomp;
} svp_counters_t;

static inline int svp_read(svp_counters_t *out) {
  size_t len;

  len = sizeof(out->zval_comp);
  if (sysctlbyname("vm.compressor.svp.zval_compressions", &out->zval_comp, &len, NULL, 0))
    return -1;

  len = sizeof(out->nzval_comp);
  if (sysctlbyname("vm.compressor.svp.nzval_compressions", &out->nzval_comp, &len, NULL, 0))
    return -1;

  len = sizeof(out->zval_decomp);
  if (sysctlbyname("vm.compressor.svp.zval_decompressions", &out->zval_decomp, &len, NULL, 0))
    return -1;

  len = sizeof(out->nzval_decomp);
  if (sysctlbyname("vm.compressor.svp.nzval_decompressions", &out->nzval_decomp, &len, NULL, 0))
    return -1;

  return 0;
}

static inline void svp_delta(const svp_counters_t *before, const svp_counters_t *after,
                             svp_counters_t *delta) {
  delta->zval_comp   = after->zval_comp   - before->zval_comp;
  delta->nzval_comp  = after->nzval_comp  - before->nzval_comp;
  delta->zval_decomp = after->zval_decomp - before->zval_decomp;
  delta->nzval_decomp= after->nzval_decomp- before->nzval_decomp;
}

/* Classify page type from SVP counter deltas. */
typedef enum {
  PAGE_CLASS_ZERO,         /* zval_comp incremented */
  PAGE_CLASS_SINGLE_VALUE, /* nzval_comp incremented */
  PAGE_CLASS_NORMAL,       /* neither incremented */
  PAGE_CLASS_AMBIGUOUS     /* both incremented (noise) */
} page_class_t;

static inline page_class_t svp_classify(const svp_counters_t *delta) {
  int z  = delta->zval_comp  > 0;
  int nz = delta->nzval_comp > 0;
  if (z && !nz) return PAGE_CLASS_ZERO;
  if (!z && nz) return PAGE_CLASS_SINGLE_VALUE;
  if (!z && !nz) return PAGE_CLASS_NORMAL;
  return PAGE_CLASS_AMBIGUOUS;
}

static const char *page_class_str[] = {
  "ZERO", "SINGLE_VALUE", "NORMAL", "AMBIGUOUS"
};

#endif /* SVP_H */
