json_object('evidence',json_array(json(CASE
 WHEN reason='UnsupportedMacroGeneratedModule' THEN json_object(
 'reason',reason,'boundary',boundary,'subject_level','module',
 'unit_key',hex(evidence_unit_key),'module_path',evidence_module_path,
 'kind','macro_invocation','namespace','macro','origin','invocation',
 'name','','decided',json('false'))
 ELSE json_object('reason',reason,'boundary',boundary) END)))