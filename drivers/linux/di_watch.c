// SPDX-License-Identifier: GPL-2.0-only
/* A read-only driver lifecycle sensor. No interception, writes or control channel. */
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/timekeeping.h>
#include <linux/vmalloc.h>

#ifndef DI_CAPACITY
#define DI_CAPACITY 128
#endif
#if DI_CAPACITY < 16 || DI_CAPACITY > 256
#error "Invalid event capacity"
#endif
#define SNAPSHOT_BYTES (128 + DI_CAPACITY * (64 + MODULE_NAME_LEN * 2))

struct watch_entry {
	u64 sequence;
	time64_t at;
	bool live;
	char name[MODULE_NAME_LEN];
};

struct watch_snapshot {
	size_t length;
	char data[SNAPSHOT_BYTES];
};

static struct watch_entry ring[DI_CAPACITY];
static DEFINE_MUTEX(ring_lock);
static u64 sequence;
static u64 epoch;

static int watch_notice(struct notifier_block *unused, unsigned long state, void *arg)
{
	struct module *owner = arg;
	struct watch_entry *item;

	if (state != MODULE_STATE_LIVE && state != MODULE_STATE_GOING)
		return NOTIFY_DONE;
	mutex_lock(&ring_lock);
	item = &ring[sequence % DI_CAPACITY];
	item->sequence = ++sequence;
	item->at = ktime_get_real_seconds();
	item->live = state == MODULE_STATE_LIVE;
	strscpy(item->name, owner->name, sizeof(item->name));
	mutex_unlock(&ring_lock);
	return NOTIFY_OK;
}

static struct notifier_block watch_notifier = {
	.notifier_call = watch_notice,
};

static int watch_open(struct inode *inode, struct file *file)
{
	struct watch_snapshot *snapshot;
	size_t n;
	u64 count, start, i;

	if (file->f_mode & FMODE_WRITE)
		return -EACCES;
	snapshot = vzalloc(sizeof(*snapshot));
	if (!snapshot)
		return -ENOMEM;
	mutex_lock(&ring_lock);
	count = min_t(u64, sequence, DI_CAPACITY);
	start = sequence - count;
	n = scnprintf(snapshot->data, SNAPSHOT_BYTES, "DI1 %016llx %llu %llu\n",
		      epoch, sequence, count);
	for (i = 0; i < count; ++i) {
		const struct watch_entry *e = &ring[(start + i) % DI_CAPACITY];
		size_t len = strnlen(e->name, MODULE_NAME_LEN);

		n += scnprintf(snapshot->data + n, SNAPSHOT_BYTES - n,
			       "%llu %lld %c ", e->sequence, (s64)e->at, e->live ? 'L' : 'U');
		bin2hex(snapshot->data + n, e->name, len);
		n += len * 2;
		snapshot->data[n++] = '\n';
	}
	mutex_unlock(&ring_lock);
	snapshot->length = n;
	file->private_data = snapshot;
	return nonseekable_open(inode, file);
}

static ssize_t watch_read(struct file *file, char __user *to, size_t count, loff_t *off)
{
	struct watch_snapshot *snapshot = file->private_data;

	return simple_read_from_buffer(to, count, off, snapshot->data, snapshot->length);
}

static int watch_release(struct inode *inode, struct file *file)
{
	vfree(file->private_data);
	return 0;
}

static const struct file_operations watch_fops = {
	.owner = THIS_MODULE,
	.open = watch_open,
	.read = watch_read,
	.release = watch_release,
};

static struct miscdevice watch_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "di_module_watch",
	.fops = &watch_fops,
	.mode = 0400,
};

static int __init watch_init(void)
{
	int ret;

	epoch = get_random_u64();
	ret = register_module_notifier(&watch_notifier);
	if (ret)
		return ret;
	ret = misc_register(&watch_device);
	if (ret)
		unregister_module_notifier(&watch_notifier);
	return ret;
}

static void __exit watch_exit(void)
{
	misc_deregister(&watch_device);
	unregister_module_notifier(&watch_notifier);
}

module_init(watch_init);
module_exit(watch_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Read-only kernel module lifecycle events for Dynamic Immunity");
