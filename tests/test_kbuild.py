"""Source file -> module and options, from Makefile text."""

import unittest

from patchlag import kbuild as K

TREE = {
    "Kbuild": "obj-y += kernel/ mm/ fs/ drivers/\nobj-$(CONFIG_NET) += net/\n",
    "mm/Makefile": "obj-y := filemap.o\nobj-$(CONFIG_SWAP) += swapfile.o # comment.o\n",
    "fs/Makefile": "obj-$(CONFIG_EXT4_FS) += ext4/\nobj-$(CONFIG_XFS_FS) += xfs/\n",
    "fs/ext4/Makefile": "obj-$(CONFIG_EXT4_FS) += ext4.o\next4-y := balloc.o \\\n\t inode.o\n"
                        "ext4-$(CONFIG_FS_VERITY) += verity.o\n",
    "fs/xfs/Makefile": "obj-$(CONFIG_XFS_FS) += xfs.o\nxfs-y += $(addprefix libxfs/, xfs_ag.o xfs_bmap.o)\n",
    "drivers/Makefile": "obj-$(subst m,y,$(CONFIG_MMC)) += mmc/\nobj-${CONFIG_USB4} += thunderbolt/\nobj-y += gpu/drm/\n",
    "drivers/mmc/Makefile": "obj-$(CONFIG_MMC_SDHCI) += sdhci-core.o\n",
    "drivers/thunderbolt/Makefile": "obj-${CONFIG_USB4} := thunderbolt.o\nthunderbolt-objs := nhi.o\n",
    "drivers/gpu/drm/Makefile": "obj-$(CONFIG_DRM_AMDGPU) += amd/amdgpu/\nobj-$(CONFIG_DRM_I915) += i915/\n",
    "drivers/gpu/drm/amd/amdgpu/Makefile": "obj-$(CONFIG_DRM_AMDGPU) += amdgpu.o\namdgpu-y := amdgpu_drv.o $(STRANGE_LIST)\n",
    "drivers/gpu/drm/i915/Makefile": "gem-y += \\\n\tgem/object.o \\\n\tgem/mman.o\ngem-$(CONFIG_ACPI) += gem/acpi.o\nPXP := pxp/pxp.o\n"
                                     "i915-y += \\\n\ti915_driver.o \\\n\t$(gem-y) \\\n\t$(PXP)\n"
                                     "i915-$(CONFIG_DRM_I915_SELFTEST) += gem/selftests/huge.o\nobj-$(CONFIG_DRM_I915) += i915.o\n",
    "net/Makefile": "obj-$(CONFIG_INET) += ipv4/\n",
    "net/ipv4/Makefile": "obj-y := tcp.o\n",
    "arch/x86/Kbuild": "obj-$(CONFIG_KVM) += kvm/\n",
    "arch/x86/kvm/Makefile": "obj-$(CONFIG_KVM_AMD) += kvm-amd.o\nkvm-amd-y += svm.o\n",
}


class TestKbuild(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.objs = K.places(TREE)
        cls.dirs = K.by_directory(cls.objs)

    def at(self, path):
        return K.locate(path, self.objs, self.dirs)

    def test_composite_module_and_nested_options(self):
        self.assertEqual(self.at("fs/ext4/inode.c"), {("ext4", ("CONFIG_EXT4_FS",))})
        self.assertEqual(self.at("fs/ext4/verity.c"), {("ext4", ("CONFIG_EXT4_FS", "CONFIG_FS_VERITY"))})
        self.assertEqual(self.at("net/ipv4/tcp.c"), {("tcp", ("CONFIG_NET", "CONFIG_INET"))})

    def test_always_built_and_comments(self):
        self.assertEqual(self.at("mm/filemap.c"), {("filemap", ())})
        self.assertIsNone(self.at("mm/comment.c"))

    def test_makefile_functions(self):
        self.assertEqual(self.at("fs/xfs/libxfs/xfs_bmap.c"), {("xfs", ("CONFIG_XFS_FS",))})
        self.assertEqual(self.at("drivers/mmc/sdhci-core.c"), {("sdhci_core", ("+CONFIG_MMC", "CONFIG_MMC_SDHCI"))})
        self.assertEqual(self.at("drivers/thunderbolt/nhi.c"), {("thunderbolt", ("CONFIG_USB4",))})

    def test_lists_inside_lists(self):
        self.assertEqual(self.at("drivers/gpu/drm/i915/gem/object.c"), {("i915", ("CONFIG_DRM_I915",))})
        self.assertEqual(self.at("drivers/gpu/drm/i915/pxp/pxp.c"), {("i915", ("CONFIG_DRM_I915",))})
        self.assertEqual(self.at("drivers/gpu/drm/i915/gem/acpi.c"), {("i915", ("CONFIG_DRM_I915", "CONFIG_ACPI"))})
        loop = K.places({"Kbuild": "obj-y += $(a-y)\na-y += $(b-y) x.o\nb-y += $(a-y)\n"})
        self.assertEqual(loop, {"x": {("x", ())}})

    def test_option_spans(self):
        self.assertEqual(K.option_spans({"6.8": {"Kbuild": "CONFIG_OLD CONFIG_NET"}, "6.12": {"Kbuild": "CONFIG_NET"},
                                         "7.0": {"Kbuild": "CONFIG_NET CONFIG_NEW"}}),
                         {"CONFIG_NEW": ["7.0", ""], "CONFIG_OLD": ["", "6.8"]})

    def test_architecture(self):
        self.assertEqual(self.at("arch/x86/kvm/svm.c"), {("kvm_amd", ("ARCH_x86", "CONFIG_KVM", "CONFIG_KVM_AMD"))})
        self.assertEqual(self.at("arch/sparc/kernel/irq.c"), {("", ("ARCH_sparc",))})

    def test_unreadable_rule_falls_back_to_the_driver_around_it(self):
        self.assertEqual(self.at("drivers/gpu/drm/amd/display/dc.c"), {("amdgpu", ("CONFIG_DRM_AMDGPU",))})
        self.assertEqual({m for m, _ in self.at("fs/ext4/ext4.h")}, {"ext4"})

    def test_shared_and_non_kernel_files(self):
        self.assertIsNone(self.at("include/linux/skbuff.h"))   # every machine has it
        self.assertIsNone(self.at("kernel/sched/fair.c"))
        self.assertEqual(self.at("tools/lib/bpf/btf.c"), set())  # not in the kernel at all


if __name__ == "__main__":
    unittest.main()
