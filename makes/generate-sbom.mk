# Emits the SBOM fragment of a component, later collected by generate_sbom.py
#
# Inputs (read at include time, SBOM_* ones are reset afterwards):
# - NAME           - component name
# - SBOM_TYPE      - binary, static-lib, kernel or bootloader
# - SBOM_ARTIFACTS - built files of the component (missing ones are skipped)
# - SBOM_VERSION   - version (default: Phoenix-RTOS version)
# - SBOM_DEPS      - names of components linked into this one
# - SBOM_PORT_LIBS - paths of other libraries linked into this one (ports, phoenix-builder libs)
# - LICENSE        - SPDX expression of the component's own code (NONE: all code is vendored, default: REPO_LICENSE)
# - REPO_LICENSE   - license of the repository's own code, set once in its top-level Makefile
# - CPE, PURL      - optional identifiers
# - LOCAL_SBOM     - CycloneDX SBOM(s) of vendored third-party code, relative to LOCAL_DIR
# - LOCAL_DIR      - component directory, scanned for licensing info (default: current dir)
# - BUILD_DIR      - where the fragment is written (set by Makefile.common)
# - PREFIX_PROJECT - project root, paths in the fragment are recorded relative to it
#
# Output:
# - SBOM_FRAG      - the fragment, add it as a prerequisite of the component target

SBOM_FRAG := $(BUILD_DIR)/$(NAME).sbom.json
SBOM_EXTRA := $(if $(LOCAL_SBOM),$(abspath $(addprefix $(LOCAL_DIR),$(LOCAL_SBOM))))

# $(call sbom-path,paths) - absolute paths made relative to PREFIX_PROJECT (paths outside of it stay absolute)
sbom-path = $(strip $(if $(PREFIX_PROJECT),$(patsubst $(abspath $(PREFIX_PROJECT))/%,%,$(abspath $(1))),$(abspath $(1))))

# Capture metadata at parse time via target-specific variables
$(SBOM_FRAG): SBOM_NAME := $(NAME)
$(SBOM_FRAG): SBOM_TYPE := $(SBOM_TYPE)
$(SBOM_FRAG): SBOM_ARTIFACTS := $(call sbom-path,$(SBOM_ARTIFACTS))
$(SBOM_FRAG): SBOM_SOURCE_DIR := $(call sbom-path,$(or $(LOCAL_DIR),.))
$(SBOM_FRAG): SBOM_EXTRA := $(call sbom-path,$(SBOM_EXTRA))
$(SBOM_FRAG): SBOM_DEPS := $(strip $(SBOM_DEPS))
$(SBOM_FRAG): SBOM_PORT_LIBS := $(call sbom-path,$(SBOM_PORT_LIBS))
$(SBOM_FRAG): SBOM_VERSION := $(SBOM_VERSION)
$(SBOM_FRAG): SBOM_CPE := $(CPE)
$(SBOM_FRAG): SBOM_PURL := $(PURL)
$(SBOM_FRAG): SBOM_LICENSE := $(or $(LICENSE),$(REPO_LICENSE))

# Metadata may come from outside the Makefile (e.g. command line variables), so the fragment is always
# regenerated, but replaced only if changed.
.PHONY: sbom-fragment-force
$(SBOM_FRAG): $(SBOM_EXTRA) sbom-fragment-force
	@mkdir -p $(dir $@)
	@jq -n \
		--arg name '$(SBOM_NAME)' \
		--arg version '$(SBOM_VERSION)' \
		--arg type '$(SBOM_TYPE)' \
		--arg license '$(SBOM_LICENSE)' \
		--arg cpe '$(SBOM_CPE)' \
		--arg purl '$(SBOM_PURL)' \
		--arg deps '$(SBOM_DEPS)' \
		--arg ports_libs '$(SBOM_PORT_LIBS)' \
		--arg artifacts '$(SBOM_ARTIFACTS)' \
		--arg source_dir '$(SBOM_SOURCE_DIR)' \
		--arg extra_sbom '$(SBOM_EXTRA)' \
		'$$ARGS.named | (.deps, .ports_libs, .artifacts, .extra_sbom) |= (split(" ") | map(select(. != "")))' > $@.tmp
	@if cmp -s $@.tmp $@; then rm $@.tmp; else echo 'SBOM $(SBOM_NAME)'; mv $@.tmp $@; fi

SBOM_TYPE :=
SBOM_ARTIFACTS :=
SBOM_VERSION :=
SBOM_DEPS :=
SBOM_PORT_LIBS :=
