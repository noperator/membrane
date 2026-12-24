package main

import (
	"bytes"
	"maps"
	"testing"

	"github.com/cilium/ebpf/btf"
)

// A shifted argument can make the verifier treat the previous LSM result as
// a pointer. Exercise selection against the compiled policy before any load.
func TestPolicySetattrSignature(t *testing.T) {
	integer := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	idmap := &btf.Pointer{Target: &btf.Struct{Name: "mnt_idmap"}}
	dentry := &btf.Pointer{Target: &btf.Struct{Name: "dentry"}}
	iattr := &btf.Pointer{Target: &btf.Struct{Name: "iattr"}}
	proto := func(result btf.Type, args ...btf.Type) *btf.FuncProto {
		p := &btf.FuncProto{Return: result}
		for _, arg := range args {
			p.Params = append(p.Params, btf.FuncParam{Type: arg})
		}
		return p
	}
	for _, tc := range []struct {
		name string
		hook btf.Type
		want string
	}{
		{"older kernel", proto(integer, dentry, iattr), "policy_inode_setattr"},
		{"idmapped kernel", proto(integer, idmap, dentry, iattr), "policy_inode_setattr_idmap"},
		{"missing hook", nil, ""},
		{"missing prototype", integer, ""},
		{"wrong argument order", proto(integer, dentry, idmap, iattr), ""},
		{"wrong pointer type", proto(integer, idmap, iattr), ""},
		{"non-pointer argument", proto(integer, dentry, integer), ""},
		{"missing argument", proto(integer, dentry), ""},
		{"extra argument", proto(integer, idmap, dentry, iattr, integer), ""},
		{"wide return", proto(&btf.Int{Size: 8, Encoding: btf.Signed}, dentry, iattr), ""},
		{"unsigned return", proto(&btf.Int{Size: 4}, dentry, iattr), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			types := []btf.Type{integer}
			if tc.hook != nil {
				types = append(types, &btf.Func{Name: "bpf_lsm_inode_setattr", Type: tc.hook, Linkage: btf.GlobalFunc})
			}
			builder, err := btf.NewBuilder(types)
			if err != nil {
				t.Fatal(err)
			}
			data, err := builder.Marshal(nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			kernel, err := btf.LoadSpecFromReader(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			spec, err := loadPolicy()
			if err != nil {
				t.Fatal(err)
			}
			before := maps.Clone(spec.Programs)
			if tc.want != "" {
				delete(spec.Programs, tc.want)
				incomplete := maps.Clone(spec.Programs)
				if err := selectPolicySetattr(spec, kernel); err == nil || !maps.Equal(spec.Programs, incomplete) {
					t.Fatalf("missing %s must fail without changing the collection: %v", tc.want, err)
				}
				spec.Programs[tc.want] = before[tc.want]
			}
			err = selectPolicySetattr(spec, kernel)
			if tc.want == "" {
				if err == nil || !maps.Equal(spec.Programs, before) {
					t.Fatalf("unsupported signature must fail before changing the collection: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for name, program := range before {
				if program.AttachTo == "inode_setattr" && name != tc.want {
					delete(before, name)
				}
			}
			if len(spec.Programs) != 19 || !maps.Equal(spec.Programs, before) || spec.Programs[tc.want].AttachTo != "inode_setattr" {
				t.Fatalf("expected all 19 mandatory hooks, including only %s for inode_setattr", tc.want)
			}
		})
	}
}
