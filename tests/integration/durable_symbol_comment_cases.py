"""Durable-write cases for SymbolLabelService and CommentService operations.

``check(endpoint, good, bad)`` is supplied by the integration runner. ``endpoint``
has no slash; ``good`` and ``bad`` are argument dictionaries (the runner adds the
program selector and lease). ``good`` must produce one structured success object
and ``bad`` one structured rejection. Order is significant: later cases consume
state (labels, data names) created by earlier ones.

Prerequisites on the synthetic program: a function at ``code_address`` and a
defined data item at ``data_address`` (not inside the function, no other symbol
than the default one).
"""

# Rejection inputs must fail deterministically by validation, independent of the
# project's strict/non-strict naming policy (which can downgrade a naming
# rejection to a warning).
BAD_ADDRESS = "not-an-address"


def symbol_comment_cases(check, code_address="1000", data_address="2000"):
    # --- labels -----------------------------------------------------------
    check("create_label",
          {"address": code_address, "name": "durable_label_a"},
          {"address": BAD_ADDRESS, "name": "durable_label_bad"})
    check("rename_label",
          {"address": code_address, "old_name": "durable_label_a", "new_name": "durable_label_b"},
          {"address": code_address, "old_name": "durable_label_missing", "new_name": "durable_label_c"})
    check("batch_create_labels",
          {"labels": [{"address": code_address, "name": "durable_batch_a"}]},
          {"labels": [{"address": code_address, "name": "durable_batch_partial"},
                      {"address": BAD_ADDRESS, "name": "durable_batch_invalid"}]})
    # Code address: rename_or_label delegates to create_label.
    check("rename_or_label",
          {"address": code_address, "name": "durable_label_c"},
          {"address": BAD_ADDRESS, "name": "durable_label_d"})

    # --- data / globals ---------------------------------------------------
    check("rename_data",
          {"address": data_address, "new_name": "g_dwDurableCounter"},
          {"address": BAD_ADDRESS, "new_name": "g_dwDurableBad"})
    check("rename_global_variable",
          {"old_name": "g_dwDurableCounter", "new_name": "g_dwDurableTotal"},
          {"old_name": "g_dwDurableAbsent", "new_name": "g_dwDurableOther"})

    # --- comments ---------------------------------------------------------
    check("set_comment",
          {"address": code_address, "comment": "Durable listing comment", "type": "eol"},
          {"address": code_address, "comment": "Durable listing comment", "type": "no_such_kind"})
    check("set_decompiler_comment",
          {"address": code_address, "comment": "Durable decompiler comment"},
          {"address": BAD_ADDRESS, "comment": "Durable decompiler comment"})
    check("set_disassembly_comment",
          {"address": code_address, "comment": "Durable disassembly comment"},
          {"address": BAD_ADDRESS, "comment": "Durable disassembly comment"})
    check("set_plate_comment",
          {"address": code_address, "comment": "Durable plate comment"},
          {"address": BAD_ADDRESS, "comment": "Durable plate comment"})
    check("batch_set_comments",
          {"address": code_address,
           "decompiler_comments": [{"address": code_address, "comment": "Durable batch pre"}],
           "disassembly_comments": [{"address": code_address, "comment": "Durable batch eol"}]},
          {"address": code_address,
           "decompiler_comments": [{"address": BAD_ADDRESS, "comment": "Invalid batch entry"}]})
    check("clear_function_comments",
          {"address": code_address},
          {"address": BAD_ADDRESS})
