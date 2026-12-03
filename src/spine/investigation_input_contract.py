"""Explicit compatibility boundary for immutable retained-evidence projections.

The contract is detected from saved fields. No historical input is upgraded,
rewritten or supplied with inferred source facts by this module.
"""
from spine.association import fingerprint


CONTRACT = 'retained_evidence_projection/1'
ACQUISITION_CONTRACT = 'retained_acquisition_anchor/1'
REASONING_CONTRACT = 'retained_reasoning_projection/1'
QUEUED_REASONING_CONTRACT = 'queued_reasoning_input/1'
ACQUISITION_FIELDS = {'record_id', 'view_id', 'raw_sha256', 'source_scope',
                      'event_time', 'retained_document', 'document_sha256'}
ITEM_FIELDS = {'record_id', 'view_id', 'raw_sha256', 'source', 'source_scope',
               'event', 'event_time', 'host', 'process', 'collector', 'attributes',
               'retained_document', 'document_sha256'}
DOCUMENT_FIELDS = {'record_id', 'raw', 'source', 'provenance', 'event',
                   'event_time', 'host', 'attributes', 'collector'}


class HistoricalInputBlocked(ValueError):
    """A recognized incompatible input; never a sufficient/negative verdict."""
    def __init__(self, reason, paths, historical, *, contract=CONTRACT):
        super().__init__(reason)
        self.details = {
            'schema_version': 'investigation_input_block/1', 'status': 'blocked',
            'required_contract': contract, 'reason': reason, 'paths': paths[:16],
            'historical_input_sha256': fingerprint(historical),
            'original_input_modified': False, 'final_output_approved': False,
        }


def require_retained_evidence(historical):
    """Check structure before shared readers directly index retained fields."""
    return _require_projection(historical, ITEM_FIELDS, CONTRACT)


def require_acquisition_evidence(historical):
    """Acquisition needs source anchors, without redundant scenario projections."""
    return _require_projection(historical, ACQUISITION_FIELDS, ACQUISITION_CONTRACT)


def require_reasoning_evidence(historical, state):
    """Reason only over a supported saved projection; never fill absent facts."""
    require_retained_evidence(historical)
    _require_reasoning_state(state, historical, 'state')
    return REASONING_CONTRACT


def _require_reasoning_state(state, historical, prefix, *, contract=REASONING_CONTRACT):
    def block(reason, paths):
        raise HistoricalInputBlocked(reason, paths, historical, contract=contract)
    if not isinstance(state, dict): block('invalid_reasoning_state', [prefix])
    missing=[prefix+'.'+key for key in ('questions','findings','contradictions','evidence_links')
             if not isinstance(state.get(key), list)]
    if missing: block('unsupported_reasoning_state_projection', missing)
    for index,question in enumerate(state['questions']):
        path=f'{prefix}.questions[{index}]'
        if not isinstance(question, dict): block('invalid_reasoning_question', [path])
        missing=[path+'.'+key for key in ('id','question','status') if not isinstance(question.get(key),str)]
        if missing: block('incomplete_reasoning_question', missing)
        if question.get('evidence_request') is not None and not isinstance(question['evidence_request'],dict):
            block('invalid_reasoning_request',[path+'.evidence_request'])
        for key in ('depends_on_record_ids','evidence_view_ids'):
            if key in question and not isinstance(question[key],list): block('invalid_reasoning_question_links',[path+'.'+key])
    for field in ('findings','evidence_links'):
        for index,value in enumerate(state[field]):
            if not isinstance(value,dict): block('invalid_reasoning_state_item',[f'{prefix}.{field}[{index}]'])
    return contract


def require_queued_reasoning(document, historical):
    """Recognize the retained pre-versioned envelope and explicit v1 envelopes.

    The embedded basis has always been versioned. Its exact saved bytes and
    request remain authoritative; compatibility does not reserialize a job.
    """
    def block(reason, paths):
        raise HistoricalInputBlocked(reason, paths, historical, contract=QUEUED_REASONING_CONTRACT)
    if not isinstance(document,dict): block('unsupported_queued_input_container',['queued_input'])
    if document.get('schema_version') not in (None,QUEUED_REASONING_CONTRACT):
        block('unsupported_queued_input_version',['queued_input.schema_version'])
    missing=['queued_input.'+key for key in ('basis','request','model','retry') if key not in document]
    if missing: block('incomplete_queued_reasoning_input',missing)
    if document['model']!='qwen2.5:7b-instruct': block('unsupported_queued_model',['queued_input.model'])
    if not isinstance(document['request'],dict): block('invalid_queued_request',['queued_input.request'])
    basis=document['basis']
    if not isinstance(basis,dict): block('invalid_queued_reasoning_basis',['queued_input.basis'])
    if basis.get('schema_version')!='evidence_linked_investigation_reasoning/1':
        block('unsupported_queued_reasoning_basis_version',['queued_input.basis.schema_version'])
    fields={'state':dict,'policy':dict,'source_config':dict,'documents':list,'artifacts':list,
            'analyst_contexts':list,'source_conflicts':list,'receipts':list,'artifact_population':dict}
    missing=['queued_input.basis.'+key for key,kind in fields.items() if not isinstance(basis.get(key),kind)]
    missing+=['queued_input.basis.'+key for key in ('case_id','task_id','state_input_sha256')
              if not isinstance(basis.get(key),str)]
    if type(basis.get('case_revision')) is not int: missing.append('queued_input.basis.case_revision')
    if missing: block('incomplete_queued_reasoning_basis',missing)
    _require_reasoning_state(basis['state'],historical,'queued_input.basis.state',contract=QUEUED_REASONING_CONTRACT)
    for index,source in enumerate(basis['documents']):
        prefix=f'queued_input.basis.documents[{index}]'
        if not isinstance(source,dict): block('invalid_queued_source_document',[prefix])
        missing=[prefix+'.'+key for key in DOCUMENT_FIELDS if key not in source]
        for key in ('event','raw','provenance','attributes'):
            if not isinstance(source.get(key),dict): missing.append(prefix+'.'+key)
        if isinstance(source.get('raw'),dict) and 'sha256' not in source['raw']: missing.append(prefix+'.raw.sha256')
        if missing: block('incomplete_queued_source_document',sorted(set(missing)))
    for index,value in enumerate(basis['artifacts']):
        prefix=f'queued_input.basis.artifacts[{index}]'
        if not isinstance(value,dict): block('invalid_queued_artifact',[prefix])
        missing=[prefix+'.'+key for key in ('artifact_id','raw_sha256','result') if key not in value]
        if not isinstance(value.get('result'),dict): missing.append(prefix+'.result')
        if missing: block('incomplete_queued_artifact',sorted(set(missing)))
    for index,value in enumerate(basis['analyst_contexts']):
        prefix=f'queued_input.basis.analyst_contexts[{index}]'
        if not isinstance(value,dict): block('invalid_queued_analyst_context',[prefix])
        missing=[prefix+'.'+key for key in ('context_id','question_id','authorization','statement','operator','reference','scope') if key not in value]
        if not isinstance(value.get('scope'),dict): missing.append(prefix+'.scope')
        if missing: block('incomplete_queued_analyst_context',sorted(set(missing)))
    return QUEUED_REASONING_CONTRACT


def _require_projection(historical, required_fields, contract):
    def block(reason, paths):
        raise HistoricalInputBlocked(reason, paths, historical, contract=contract)
    if not isinstance(historical, dict) or not isinstance(historical.get('evidence'), list):
        block('unsupported_historical_evidence_container', ['evidence'])
    for index, item in enumerate(historical['evidence']):
        prefix = f'evidence[{index}]'
        if not isinstance(item, dict):
            block('invalid_historical_evidence_item', [prefix])
        if 'retained_document' not in item:
            block('legacy_projection_without_retained_document', [prefix + '.retained_document'])
        missing = sorted(required_fields - set(item))
        if missing:
            block('incomplete_retained_evidence_projection', [prefix + '.' + name for name in missing])
        document = item['retained_document']
        if not isinstance(document, dict):
            block('invalid_retained_document', [prefix + '.retained_document'])
        missing = sorted(DOCUMENT_FIELDS - set(document))
        paths = [prefix + '.retained_document.' + name for name in missing]
        for container, field in [('raw', 'sha256'), ('provenance', 'source_scope')]:
            if not isinstance(document.get(container), dict) or field not in document[container]:
                paths.append(prefix + '.retained_document.' + container + '.' + field)
        if not isinstance(document.get('attributes'), dict):
            paths.append(prefix + '.retained_document.attributes')
        if paths:
            block('incomplete_retained_document', paths)
    return contract
