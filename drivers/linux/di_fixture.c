// SPDX-License-Identifier: GPL-2.0-only
/* Inert load/unload fixture for the disposable guest. */
#include <linux/module.h>
static int __init fixture_init(void) { return 0; }
static void __exit fixture_exit(void) {}
module_init(fixture_init);
module_exit(fixture_exit);
MODULE_LICENSE("GPL");
