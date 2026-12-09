# Structure resize workflow (MCP)

Generic guidance for growing, shrinking, or rebuilding C/C++ structures in Ghidra via MCP. Examples use typical Win32/MSVC PE layouts (`MyStruct`, `Widget`); substitute your program's recovered type names.

## When to use which tool

| Goal | Tool |
|------|------|
| Create a new struct | `create_struct` |
| 1-byte demangler/placeholder blocks same name | `create_struct` with `replace_placeholder=true`, or `resolve_duplicate_type` then `create_struct` |
| Grow/shrink total size, keep fields that still fit | `resize_struct` |
| Set explicit ABI alignment on a fixed-layout, unpacked struct | `set_struct_alignment` |
| Replace entire layout (export → edit → re-import) | `recreate_struct` |
| Add a field inside padding or undefined bytes | `add_struct_field` with `offset` (or `modify_struct_field` with `offset:N`) |
| Change one field's type | `modify_struct_field_type` or `embed_struct_field` (by-value nested struct) |
| Remove unused `/Demangler` stub | `resolve_duplicate_type` |
| Fix `void * this` after member-function prototype | `set_function_this_type` |

## Example: grow `Widget` (0x40 → 0x60)

After field recovery, you may need padding for a vtable tail or trailing members:

```http
POST /resize_struct
{"name":"Widget","new_size":96,"preserve_fields":true,"force":false}
```

(`96` = `0x60` decimal.) Defined fields whose end offset fits within `new_size` are kept; growth pads with undefined filler.

## `resize_struct`

```http
POST /resize_struct
{"name":"MyStruct","new_size":64,"preserve_fields":true,"force":false}
```

- **`preserve_fields`** (default `true`): defined fields whose end offset fits within `new_size` are kept; growth pads with undefined filler.
- **`force`**: allow shrink past defined fields (clips trailing layout). Prefer `recreate_struct` when you need a new field map.

Shrinking from `0x40` (64) to `0x30` (48) without `force` fails if a field extends past byte 48 — the error suggests `force=true` or `recreate_struct`.

## `set_struct_alignment`

Use the absolute data type path, such as `/Demangler/Widget`. The structure must be
unpacked and its existing size must be a multiple of the requested power-of-two alignment.
The tool preserves the size, fields, and type identity. Review the alignment requirements
of any packed aggregate that embeds it by value before publishing.

## Fields inside padding

`add_struct_field` with an `offset`, and `modify_struct_field` / `modify_struct_field_type`
with `offset:N`, replace only the bytes the new field covers. Padding held as an explicit array
field is split: with `char aPad[0x20]` at 0x20, an 8-byte field at 0x28 leaves `char[8]` at 0x20 (the
head keeps the array's name and comment) and `char[0x18]` at 0x30. Undefined bytes are simply taken.
Every other field, offset, size, name and the type identity stay as they were; the response lists
`split_arrays` and `replaced_fields`.

A field that would start inside another non-array field, or swallow one that does not start at the
new offset, is refused with `field_overlap` and nothing changes: remove that field first with
`remove_struct_field`. A field at the exact offset of an existing field replaces it (a non-array
leaves its remaining bytes undefined). Leftover padding that is not a whole number of array
elements stays undefined.

Every such write is read back in the same transaction: the field must start at the requested offset
with its full size, no other field may move, change or vanish, and the size may change only to make
room for a field that ends past it. Otherwise the write is rolled back and refused with
`placement_mismatch`, naming `placed_offset`, `placed_length` and any `shifted_fields`. Successes
report `placed_offset` and `placed_length`.

On a **packed** structure Ghidra lays fields out by order and alignment, not by offset: a `byte[144]`
asked at 132 right after a 1-byte field at 128 lands at 129, and a type of another size or alignment
moves the fields after it. Such a write is refused. To put a field at an exact offset there, add an
explicit padding field before it (for example `byte[3]` at 129), use a type whose alignment puts it
there, or rebuild the layout deliberately with `recreate_struct`.

## `recreate_struct`

Replace the whole layout of a structure from a `fields` JSON array (same shape as `create_struct`):

```http
POST /recreate_struct
{"name":"MyStruct","replace_placeholder":true,"force":true,"fields":[{"name":"magic","type":"uint","offset":0},{"name":"length","type":"uint","offset":4}]}
```

- An existing structure keeps its **identity**: its components are replaced in place, so the type
  instance, universal ID, category and path stay, and every function, global, pointer and containing
  structure that uses it stays valid. `force=true` is required to replace a full-sized structure.
  Deleting and re-adding a type would turn all of those uses into `-BAD-`, so it is never done.
- A size-1 `/Demangler` placeholder is the exception: it is deleted and the canonical type created
  (`identity_preserved: false`), which is what `replace_placeholder` is for.
- A same-named type that is not a structure (enum, typedef, union) is refused with
  `type_identity_would_be_lost`; `delete_data_type` removes it explicitly.
- The layout and `size` are validated before anything is written, so a refusal changes nothing.

Use when `resize_struct` and `add_struct_field` cannot apply or you are rebuilding from `get_struct_layout` output.

## `create_struct` vs duplicates

If creation fails with "already exists":

1. Check size via `get_type_size` / `get_struct_layout`.
2. 1-byte stub → `replace_placeholder=true` or `resolve_duplicate_type`.
3. Full struct already present → `resize_struct` or `recreate_struct` instead of a second `create_struct`.

## Member functions (`__thiscall`)

Ghidra's implicit `this` is an **auto-parameter**: with auto-storage it cannot be retyped directly (the API rejects it as immutable). Instead, the auto-`this` type is derived from the function's **parent class namespace**, matched by name to a same-named structure. So `set_function_this_type` does not retype `this` — it associates the function with class `Widget` (creating the `GhidraClass` if needed and moving the function into it). No custom storage is used.

Prerequisite: a structure named `Widget` must exist (`create_struct`). Then:

```http
POST /set_function_prototype
{"function_address":"0x401000","prototype":"int __thiscall Widget_OnClick(uint msg)","calling_convention":"__thiscall"}

POST /set_function_this_type
{"function_address":"0x401000","this_type":"Widget *"}

GET /force_decompile?function_address=0x401000
```

After this the function appears as `Widget::Widget_OnClick` and the decompiler shows `this->member`, not `void *`.

**Pass:** decompilation shows `this->member`; the function is listed under class `Widget` in the Symbol Tree.

## Related

- Manual checks: [TESTING.md](TESTING.md)
- Contributing policy: [CONTRIBUTING.md](../CONTRIBUTING.md)
