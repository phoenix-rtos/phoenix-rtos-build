### simple utility/shortcut functions ###

# Converts to upper case
uppercase = $(subst a,A,$(subst b,B,$(subst c,C,$(subst d,D,$(subst e,E,$(subst f,F,$(subst g,G,$(subst h,H,$(subst i,I,$(subst j,J,$(subst k,K,$(subst l,L,$(subst m,M,$(subst n,N,$(subst o,O,$(subst p,P,$(subst q,Q,$(subst r,R,$(subst s,S,$(subst t,T,$(subst u,U,$(subst v,V,$(subst w,W,$(subst x,X,$(subst y,Y,$(subst z,Z,$1))))))))))))))))))))))))))

# Converts to lower case
lowercase = $(subst A,a,$(subst B,b,$(subst C,c,$(subst D,d,$(subst E,e,$(subst F,f,$(subst G,g,$(subst H,h,$(subst I,i,$(subst J,j,$(subst K,k,$(subst L,l,$(subst M,m,$(subst N,n,$(subst O,o,$(subst P,p,$(subst Q,q,$(subst R,r,$(subst S,s,$(subst T,t,$(subst U,u,$(subst V,v,$(subst W,w,$(subst X,x,$(subst Y,y,$(subst Z,z,$1))))))))))))))))))))))))))

# quick template for adding tests (makes xxx binary from xxx.c with optional libs/dependencies)
# $(eval $(call add_test, NAME [, LIBS][, DEP_LIBS]))
define add_test
NAME := $(1)
LOCAL_SRCS := $(1).c
LIBS := $(2)
DEP_LIBS := $(3)
include $(binary.mk)
endef

# Installs all headers found in DIR and below into PREFIX_H, as headers of the component NAME
# $(eval $(call install_headers_tree,NAME,DIR))
define install_headers_tree
HEADERS_TREE := $$(patsubst $(2)/%,$$(PREFIX_H)%,$$(shell find $(2) -type f -name '*.h' 2>/dev/null))
INSTALLED_HEADERS_TREE.$(1) += $$(HEADERS_TREE)
$$(HEADERS_TREE): $$(PREFIX_H)%.h: $(2)/%.h
	$$(HEADER)
endef

# Writes TEXT into FILE unless FILE already holds it - for recipes of files that stand for a piece of build
# configuration: make checks the timestamp again after the recipe, so the dependents of an unchanged file are not
# rebuilt.  The markers keep an empty or prefix-matching old content from comparing equal.
# Start the recipe with "+": make -n and -q have to know whether the file changes.
# $(call write_if_changed,FILE,TEXT)
write_if_changed = $(if $(subst ^~$(file <$(1))~^,,^~$(2)~^),$(shell mkdir -p "$(dir $(1))")$(file >$(1),$(2)))

# always "remade" - the prerequisite that makes the recipe of a write_if_changed file run on every build
.PHONY: .cmd-file
.cmd-file: ;

