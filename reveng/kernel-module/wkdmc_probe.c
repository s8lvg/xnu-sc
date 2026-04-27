/*
 * Minimal WKdm probe for Apple Silicon.
 *
 * Interface:
 *   /proc/wkdmc
 *     write exactly 16384 bytes -> compress via the wkdmc instruction, then
 *     decompress via wkdmd back into an internal verify buffer
 *     read back the raw compressed byte stream from the last write
 *   /proc/wkdmc_status
 *     read back the last compress status as a raw little-endian u64
 *   /proc/wkdmd_status
 *     read back the last decompress status and mismatch counter
 *       layout: u64 status, u32 mismatches, u32 reserved
 *   /proc/wkdmc_bench_iters
 *     write a little-endian u32 (1..65536) to set iteration count for the
 *     timed benchmarks that run on every wkdmc write (default 1024)
 *   /proc/wkdmc_cycles
 *     read compress-side per-iteration PMC0 cycle deltas
 *       layout: u32 n, followed by n u64 cycle counts
 *   /proc/wkdmd_cycles
 *     read decompress-side per-iteration PMC0 cycle deltas, same layout
 *
 * The proc entries are binary-only. Any higher-level decoding, size
 * inference, or pretty-printing belongs in user space.
 */

#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/proc_fs.h>
#include <linux/slab.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/preempt.h>
#include <linux/irqflags.h>

#define PAGE_SZ_16K 16384
#define DST_BUF_SZ  16384
#define PROC_NAME       "wkdmc"
#define C_STATUS_NAME   "wkdmc_status"
#define D_STATUS_NAME   "wkdmd_status"
#define ITERS_NAME      "wkdmc_bench_iters"
#define C_CYCLES_NAME   "wkdmc_cycles"
#define D_CYCLES_NAME   "wkdmd_cycles"

#define DEFAULT_ITERS 1024u
#define MAX_ITERS     65536u

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Apple Silicon wkdmc/wkdmd probe with PMC0 timing");

static struct page *src_pages;
static void *src_buf;
static void *dst_raw;
static void *dst_aligned;
static struct page *vfy_pages;
static void *vfy_buf;

static size_t last_size;
static uint64_t last_c_status;
static uint64_t last_d_status;
static uint32_t last_mismatches;

static uint32_t iter_count = DEFAULT_ITERS;
static uint64_t *c_cycles_buf;
static uint64_t *d_cycles_buf;
static uint32_t c_cycles_valid;
static uint32_t d_cycles_valid;
static DEFINE_MUTEX(wkdmc_lock);

/* Apple M1 PMU system registers. PMC0 is the fixed CPU cycle counter. */
#define APPLE_PMCR0 "s3_1_c15_c0_0"
#define APPLE_PMCR1 "s3_1_c15_c1_0"
#define APPLE_PMC0  "s3_2_c15_c0_0"

static inline uint64_t apple_pmc0_read(void)
{
	uint64_t v;
	asm volatile("mrs %0, " APPLE_PMC0 : "=r" (v));
	return v;
}

static inline uint64_t apple_pmcr0_read(void)
{
	uint64_t v;
	asm volatile("mrs %0, " APPLE_PMCR0 : "=r" (v));
	return v;
}

static inline void apple_pmcr0_write(uint64_t v)
{
	asm volatile("msr " APPLE_PMCR0 ", %0" : : "r" (v));
}

static inline uint64_t apple_pmcr1_read(void)
{
	uint64_t v;
	asm volatile("mrs %0, " APPLE_PMCR1 : "=r" (v));
	return v;
}

static inline void apple_pmcr1_write(uint64_t v)
{
	asm volatile("msr " APPLE_PMCR1 ", %0" : : "r" (v));
}

static noinline uint64_t do_wkdmc(void *src, void *dst)
{
	uint64_t status;

	asm volatile(
		"mov x0, %[src]\n\t"
		"mov x1, %[dst]\n\t"
		"dsb sy\n\t"
		".inst 0x00200820\n\t"
		"dsb sy\n\t"
		"mov %[out], x0\n\t"
		: [out] "=r" (status)
		: [src] "r" ((uint64_t)src), [dst] "r" ((uint64_t)dst)
		: "x0", "x1", "memory"
	);

	return status;
}

static noinline uint64_t do_wkdmd(void *src, void *dst)
{
	uint64_t status;

	asm volatile(
		"mov x0, %[src]\n\t"
		"mov x1, %[dst]\n\t"
		"dsb sy\n\t"
		".inst 0x00200c20\n\t"
		"dsb sy\n\t"
		"mov %[out], x0\n\t"
		: [out] "=r" (status)
		: [src] "r" ((uint64_t)src), [dst] "r" ((uint64_t)dst)
		: "x0", "x1", "memory"
	);

	return status;
}

/*
 * Run `n` iterations of either wkdmc(src_buf -> dst_aligned) when compress=true
 * or wkdmd(dst_aligned -> vfy_buf) when compress=false, recording per-iteration
 * PMC0 cycle deltas in `out`. Must be called with wkdmc_lock held.
 */
static void do_timed_batch(uint64_t *out, uint32_t n, bool compress)
{
	uint32_t i;
	uint64_t saved_pmcr0, saved_pmcr1;

	if (!out || n == 0)
		return;

	get_cpu();

	saved_pmcr0 = apple_pmcr0_read();
	saved_pmcr1 = apple_pmcr1_read();
	apple_pmcr0_write(saved_pmcr0 | 1ULL);
	apple_pmcr1_write(saved_pmcr1 | (1ULL << 16));
	asm volatile("isb");

	for (i = 0; i < n; i++) {
		unsigned long flags;
		uint64_t t0, t1;

		local_irq_save(flags);
		asm volatile("isb");
		t0 = apple_pmc0_read();

		if (compress) {
			asm volatile(
				"mov x0, %[src]\n\t"
				"mov x1, %[dst]\n\t"
				"dsb sy\n\t"
				".inst 0x00200820\n\t"
				"dsb sy\n\t"
				:
				: [src] "r" ((uint64_t)src_buf),
				  [dst] "r" ((uint64_t)dst_aligned)
				: "x0", "x1", "memory"
			);
		} else {
			asm volatile(
				"mov x0, %[src]\n\t"
				"mov x1, %[dst]\n\t"
				"dsb sy\n\t"
				".inst 0x00200c20\n\t"
				"dsb sy\n\t"
				:
				: [src] "r" ((uint64_t)dst_aligned),
				  [dst] "r" ((uint64_t)vfy_buf)
				: "x0", "x1", "memory"
			);
		}

		asm volatile("isb");
		t1 = apple_pmc0_read();
		local_irq_restore(flags);

		out[i] = t1 - t0;
	}

	apple_pmcr0_write(saved_pmcr0);
	apple_pmcr1_write(saved_pmcr1);
	asm volatile("isb");

	put_cpu();
}

static size_t scan_compressed_size(const uint8_t *buf, size_t len)
{
	ssize_t index;

	/* Byte-precise upper bound on compressed output length. The dst
	 * buffer is zero-filled before each compress, so the position of the
	 * last non-zero byte bounds the WKDM output from above. Any byte-
	 * level csize change between attacker layouts is visible; previous
	 * 64-byte rounding hid sub-64-byte leaks. */
	for (index = (ssize_t)len - 1; index >= 0; index--) {
		if (buf[index] != 0)
			return (size_t)(index + 1);
	}

	return 0;
}

static uint32_t count_mismatches(const void *a, const void *b, size_t bytes)
{
	const uint32_t *x = a;
	const uint32_t *y = b;
	size_t i, n = bytes / sizeof(uint32_t);
	uint32_t m = 0;

	for (i = 0; i < n; i++)
		if (x[i] != y[i])
			m++;
	return m;
}

static ssize_t wkdmc_write(struct file *file, const char __user *buf,
			   size_t count, loff_t *pos)
{
	if (count != PAGE_SZ_16K)
		return -EINVAL;

	mutex_lock(&wkdmc_lock);

	if (copy_from_user(src_buf, buf, PAGE_SZ_16K)) {
		mutex_unlock(&wkdmc_lock);
		return -EFAULT;
	}

	memset(dst_aligned, 0, DST_BUF_SZ);
	last_c_status = do_wkdmc(src_buf, dst_aligned);
	last_size = scan_compressed_size((const uint8_t *)dst_aligned, DST_BUF_SZ);

	memset(vfy_buf, 0, PAGE_SZ_16K);
	last_d_status = do_wkdmd(dst_aligned, vfy_buf);
	last_mismatches = count_mismatches(src_buf, vfy_buf, PAGE_SZ_16K);

	if (iter_count > 0 && c_cycles_buf && d_cycles_buf) {
		do_timed_batch(c_cycles_buf, iter_count, true);
		c_cycles_valid = iter_count;
		do_timed_batch(d_cycles_buf, iter_count, false);
		d_cycles_valid = iter_count;
	} else {
		c_cycles_valid = 0;
		d_cycles_valid = 0;
	}

	mutex_unlock(&wkdmc_lock);
	return count;
}

static ssize_t wkdmc_read(struct file *file, char __user *buf,
			  size_t count, loff_t *pos)
{
	size_t to_copy;

	mutex_lock(&wkdmc_lock);

	if (*pos >= last_size) {
		mutex_unlock(&wkdmc_lock);
		return 0;
	}

	to_copy = min(count, last_size - (size_t)*pos);
	if (copy_to_user(buf, (const uint8_t *)dst_aligned + *pos, to_copy)) {
		mutex_unlock(&wkdmc_lock);
		return -EFAULT;
	}

	mutex_unlock(&wkdmc_lock);
	*pos += to_copy;
	return to_copy;
}

static ssize_t c_status_read(struct file *file, char __user *buf,
			     size_t count, loff_t *pos)
{
	size_t to_copy;

	mutex_lock(&wkdmc_lock);

	if (*pos >= sizeof(last_c_status)) {
		mutex_unlock(&wkdmc_lock);
		return 0;
	}

	to_copy = min(count, sizeof(last_c_status) - (size_t)*pos);
	if (copy_to_user(buf, (const uint8_t *)&last_c_status + *pos, to_copy)) {
		mutex_unlock(&wkdmc_lock);
		return -EFAULT;
	}

	mutex_unlock(&wkdmc_lock);
	*pos += to_copy;
	return to_copy;
}

static ssize_t d_status_read(struct file *file, char __user *buf,
			     size_t count, loff_t *pos)
{
	struct {
		uint64_t status;
		uint32_t mismatches;
		uint32_t reserved;
	} view;
	size_t to_copy;

	mutex_lock(&wkdmc_lock);
	view.status = last_d_status;
	view.mismatches = last_mismatches;
	view.reserved = 0;
	mutex_unlock(&wkdmc_lock);

	if (*pos >= sizeof(view))
		return 0;
	to_copy = min(count, sizeof(view) - (size_t)*pos);
	if (copy_to_user(buf, (const uint8_t *)&view + *pos, to_copy))
		return -EFAULT;
	*pos += to_copy;
	return to_copy;
}

static ssize_t iters_write(struct file *file, const char __user *buf,
			   size_t count, loff_t *pos)
{
	uint32_t v;

	if (count != sizeof(v))
		return -EINVAL;
	if (copy_from_user(&v, buf, sizeof(v)))
		return -EFAULT;
	if (v == 0 || v > MAX_ITERS)
		return -EINVAL;

	mutex_lock(&wkdmc_lock);
	iter_count = v;
	mutex_unlock(&wkdmc_lock);
	return count;
}

static ssize_t iters_read(struct file *file, char __user *buf,
			  size_t count, loff_t *pos)
{
	uint32_t v;
	size_t to_copy;

	mutex_lock(&wkdmc_lock);
	v = iter_count;
	mutex_unlock(&wkdmc_lock);

	if (*pos >= sizeof(v))
		return 0;
	to_copy = min(count, sizeof(v) - (size_t)*pos);
	if (copy_to_user(buf, (const uint8_t *)&v + *pos, to_copy))
		return -EFAULT;
	*pos += to_copy;
	return to_copy;
}

/*
 * Shared read helper for cycle streams. Header is u32 count, then u64 samples.
 */
static ssize_t cycles_read_common(char __user *buf, size_t count, loff_t *pos,
				  const uint64_t *cyc, uint32_t n)
{
	size_t total = sizeof(n) + (size_t)n * sizeof(uint64_t);
	size_t to_copy;
	uint8_t *view;

	if (*pos >= total)
		return 0;
	to_copy = min(count, total - (size_t)*pos);

	if ((size_t)*pos < sizeof(n)) {
		size_t header_remaining = sizeof(n) - (size_t)*pos;
		size_t chunk = min(to_copy, header_remaining);

		view = (uint8_t *)&n + (size_t)*pos;
		if (copy_to_user(buf, view, chunk))
			return -EFAULT;
		*pos += chunk;
		return chunk;
	}

	view = (uint8_t *)cyc + ((size_t)*pos - sizeof(n));
	if (copy_to_user(buf, view, to_copy))
		return -EFAULT;
	*pos += to_copy;
	return to_copy;
}

static ssize_t c_cycles_read(struct file *file, char __user *buf,
			     size_t count, loff_t *pos)
{
	uint32_t n;
	uint64_t *cyc;
	ssize_t r;

	mutex_lock(&wkdmc_lock);
	n = c_cycles_valid;
	cyc = c_cycles_buf;
	r = cycles_read_common(buf, count, pos, cyc, n);
	mutex_unlock(&wkdmc_lock);
	return r;
}

static ssize_t d_cycles_read(struct file *file, char __user *buf,
			     size_t count, loff_t *pos)
{
	uint32_t n;
	uint64_t *cyc;
	ssize_t r;

	mutex_lock(&wkdmc_lock);
	n = d_cycles_valid;
	cyc = d_cycles_buf;
	r = cycles_read_common(buf, count, pos, cyc, n);
	mutex_unlock(&wkdmc_lock);
	return r;
}

static const struct proc_ops wkdmc_ops = {
	.proc_write = wkdmc_write,
	.proc_read = wkdmc_read,
};

static const struct proc_ops c_status_ops = { .proc_read = c_status_read };
static const struct proc_ops d_status_ops = { .proc_read = d_status_read };
static const struct proc_ops iters_ops    = { .proc_write = iters_write,
					      .proc_read = iters_read };
static const struct proc_ops c_cycles_ops = { .proc_read = c_cycles_read };
static const struct proc_ops d_cycles_ops = { .proc_read = d_cycles_read };

static int __init wkdmc_init(void)
{
	int order = get_order(PAGE_SZ_16K);

	src_pages = alloc_pages(GFP_KERNEL | __GFP_ZERO, order);
	if (!src_pages)
		return -ENOMEM;
	src_buf = page_address(src_pages);

	vfy_pages = alloc_pages(GFP_KERNEL | __GFP_ZERO, order);
	if (!vfy_pages)
		goto fail_vfy_pages;
	vfy_buf = page_address(vfy_pages);

	dst_raw = kmalloc(DST_BUF_SZ + 64, GFP_KERNEL);
	if (!dst_raw)
		goto fail_dst;
	dst_aligned = (void *)(((unsigned long)dst_raw + 63) & ~63UL);

	c_cycles_buf = vmalloc((size_t)MAX_ITERS * sizeof(uint64_t));
	if (!c_cycles_buf)
		goto fail_c_buf;
	d_cycles_buf = vmalloc((size_t)MAX_ITERS * sizeof(uint64_t));
	if (!d_cycles_buf)
		goto fail_d_buf;

	last_size = 0;
	last_c_status = 0;
	last_d_status = 0;
	last_mismatches = 0;
	c_cycles_valid = 0;
	d_cycles_valid = 0;

	if (!proc_create(PROC_NAME, 0666, NULL, &wkdmc_ops))
		goto fail_wkdmc;
	if (!proc_create(C_STATUS_NAME, 0444, NULL, &c_status_ops))
		goto fail_cstatus;
	if (!proc_create(D_STATUS_NAME, 0444, NULL, &d_status_ops))
		goto fail_dstatus;
	if (!proc_create(ITERS_NAME, 0666, NULL, &iters_ops))
		goto fail_iters;
	if (!proc_create(C_CYCLES_NAME, 0444, NULL, &c_cycles_ops))
		goto fail_ccycles;
	if (!proc_create(D_CYCLES_NAME, 0444, NULL, &d_cycles_ops))
		goto fail_dcycles;

	pr_info("wkdmc_probe: loaded (src=%px dst=%px vfy=%px)\n",
		src_buf, dst_aligned, vfy_buf);
	return 0;

fail_dcycles:
	remove_proc_entry(C_CYCLES_NAME, NULL);
fail_ccycles:
	remove_proc_entry(ITERS_NAME, NULL);
fail_iters:
	remove_proc_entry(D_STATUS_NAME, NULL);
fail_dstatus:
	remove_proc_entry(C_STATUS_NAME, NULL);
fail_cstatus:
	remove_proc_entry(PROC_NAME, NULL);
fail_wkdmc:
	vfree(d_cycles_buf);
fail_d_buf:
	vfree(c_cycles_buf);
fail_c_buf:
	kfree(dst_raw);
fail_dst:
	__free_pages(vfy_pages, order);
fail_vfy_pages:
	__free_pages(src_pages, order);
	return -ENOMEM;
}

static void __exit wkdmc_exit(void)
{
	int order = get_order(PAGE_SZ_16K);

	remove_proc_entry(D_CYCLES_NAME, NULL);
	remove_proc_entry(C_CYCLES_NAME, NULL);
	remove_proc_entry(ITERS_NAME, NULL);
	remove_proc_entry(D_STATUS_NAME, NULL);
	remove_proc_entry(C_STATUS_NAME, NULL);
	remove_proc_entry(PROC_NAME, NULL);
	vfree(d_cycles_buf);
	vfree(c_cycles_buf);
	kfree(dst_raw);
	__free_pages(vfy_pages, order);
	__free_pages(src_pages, order);
	pr_info("wkdmc_probe: unloaded\n");
}

module_init(wkdmc_init);
module_exit(wkdmc_exit);
