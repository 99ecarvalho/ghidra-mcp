"""Success/rejection exercises for every DataTypeService write in ALLOWED_OPERATIONS.

Runner contract: ``datatype_cases(check)`` where
``check(endpoint, good, bad, **kwargs)`` receives the endpoint name without a
slash plus one success and one rejection argument dictionary.  The runner adds
``program`` to both dictionaries.  Calls are ordered: later calls use types
created by earlier ones, so the runner must not reorder or skip any of them.

Callable attributes read from ``check`` (set by the runner):
  * ``check.apply_address`` (default ``0x2010``, needs 12 clearable bytes) for
    apply_data_type and ``check.global_address`` (default ``0x2020``, 4 bytes)
    for set_global, both in the writable data block of the synthetic Program.
  * ``check.unique`` (optional): short token making type names unique per run.

Typed arguments: ``fields``/``values`` are real JSON lists/objects (body
params).  ``parameters`` of create_function_signature is declared ``String``
by the endpoint and parsed as name:type pairs, so it is sent as the JSON
object string ``{"name": "type"}``.

Rejections are deterministic and write nothing: missing target type or field,
duplicate target, unresolvable type, or malformed required value.
"""

import uuid

COVERED = (
    "create_data_type_category", "create_struct", "create_enum", "create_union",
    "create_typedef", "clone_data_type", "create_array_type", "create_pointer_type",
    "create_function_signature", "apply_data_type", "add_struct_field",
    "modify_struct_field", "modify_struct_field_type", "embed_struct_field",
    "resize_struct", "set_struct_alignment", "recreate_struct", "resolve_duplicate_type",
    "remove_struct_field", "rename_data_type", "move_data_type_to_category",
    "set_global",
)


def datatype_cases(check):
    apply_address = getattr(check, "apply_address", "0x2010")
    global_address = getattr(check, "global_address", "0x2020")
    token = getattr(check, "unique", None) or uuid.uuid4().hex[:8]
    absent = "DurAbsent_" + token

    cat = "/DurCases_" + token
    struct = "DurS_" + token
    inner = "DurInner_" + token
    enum = "DurE_" + token
    union = "DurU_" + token
    typedef = "DurT_" + token
    clone = "DurClone_" + token
    array = "DurArr_" + token
    pointer = "DurPtr_" + token
    sig = "DurSig_" + token
    renamed = "DurRenamed_" + token
    recreated = "DurRec_" + token
    moved = cat + "/Moved"
    fields = [{"name": "nFirst", "type": "int", "offset": 0},
              {"name": "nSecond", "type": "int", "offset": 4},
              {"name": "nThird", "type": "int", "offset": 8}]

    check("create_data_type_category",
          {"category_path": cat},
          {"category_path": ""})

    check("create_struct",
          {"name": struct, "fields": fields},
          {"name": absent, "fields": [{"name": "x", "type": "NoSuchType_" + token, "offset": 0}]})
    # Second structure, embedded later by embed_struct_field.
    check("create_struct",
          {"name": inner, "fields": [{"name": "x", "type": "int", "offset": 0}]},
          {"name": "", "fields": fields})

    check("create_enum",
          {"name": enum, "values": {"DUR_A": 0, "DUR_B": 1}, "size": 4},
          {"name": absent, "values": {"DUR_A": 0}, "size": 3})

    check("create_union",
          {"name": union, "fields": [{"name": "i", "type": "int"}, {"name": "b", "type": "byte"}]},
          {"name": "", "fields": [{"name": "i", "type": "int"}]})

    check("create_typedef",
          {"name": typedef, "base_type": "int"},
          {"name": absent, "base_type": "NoSuchType_" + token})

    check("clone_data_type",
          {"source_type": struct, "new_name": clone},
          {"source_type": absent, "new_name": "DurNeverCloned_" + token})

    check("create_array_type",
          {"base_type": "int", "length": 4, "name": array},
          {"base_type": "NoSuchType_" + token, "length": 4, "name": "DurNeverArr_" + token})

    check("create_pointer_type",
          {"base_type": struct, "name": pointer},
          {"base_type": "NoSuchType_" + token, "name": "DurNeverPtr_" + token})

    check("create_function_signature",
          {"name": sig, "return_type": "int", "parameters": '{"first": "int", "second": "byte"}'},
          {"name": "DurNeverSig_" + token, "return_type": "NoSuchType_" + token, "parameters": "{}"})

    check("apply_data_type",
          {"address": apply_address, "type_name": struct, "clear_existing": True},
          {"address": apply_address, "type_name": "NoSuchType_" + token, "clear_existing": True})

    check("add_struct_field",
          {"struct_name": struct, "field_name": "nFourth", "field_type": "int", "offset": 12},
          {"struct_name": absent, "field_name": "nFourth", "field_type": "int", "offset": 12})

    check("modify_struct_field",
          {"struct_name": struct, "field_name": "nFourth", "new_name": "nRenamed"},
          {"struct_name": struct, "field_name": "no_such_field", "new_type": "byte"})

    check("modify_struct_field_type",
          {"struct_name": struct, "field_name": "nRenamed", "new_type": "uint"},
          {"struct_name": struct, "field_name": "no_such_field", "new_type": "uint"})

    check("embed_struct_field",
          {"parent_struct": struct, "field_name": "offset:0", "embedded_struct": inner},
          {"parent_struct": struct, "field_name": "offset:0", "embedded_struct": absent})

    check("resize_struct",
          {"name": struct, "new_size": 32},
          {"name": struct, "new_size": 0})
    check("set_struct_alignment",
          {"struct_path": "/" + struct, "alignment": 8},
          {"struct_path": "/" + struct, "alignment": 64})

    check("recreate_struct",
          {"name": recreated, "fields": fields, "size": 16},
          {"name": absent, "fields": "not-a-json-array"})

    # Target of resolve_duplicate_type has no duplicate: a successful no-op
    # report for an existing type; rejection is a missing type.
    check("resolve_duplicate_type",
          {"type_name": struct, "delete_demangler_stub": False},
          {"type_name": absent, "delete_demangler_stub": False})

    check("remove_struct_field",
          {"struct_name": struct, "field_name": "nSecond"},
          {"struct_name": struct, "field_name": "no_such_field"})

    check("rename_data_type",
          {"old_name": clone, "new_name": renamed},
          {"old_name": absent, "new_name": "DurNeverRenamed_" + token})

    check("move_data_type_to_category",
          {"type_name": renamed, "category_path": moved},
          {"type_name": absent, "category_path": moved})

    check("set_global",
          {"address": global_address, "name": "g_dwDurable", "type_name": "uint",
           "plate_comment": "Durable plan global used by integration case"},
          {"address": global_address, "name": "g_dwDurable", "type_name": "NoSuchType_" + token,
           "plate_comment": "Durable plan global used by integration case"})
