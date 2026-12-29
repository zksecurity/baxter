-- Only for an empty, disposable T3 v0.1.18 database. Use the real MCP
-- serializer without launching a provider, pairing a device or running a task.
CREATE TEMP TABLE fixture_time AS SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-1 minute') AS stamp;
CREATE TEMP TABLE fixture_threads (tid TEXT, parent TEXT, relation TEXT);
INSERT INTO fixture_threads VALUES
    ('parent', NULL, NULL),
    ('command%3Achild', 'parent', 'subagent'),
    ('fork', 'parent', 'fork');

INSERT INTO orchestration_v2_projection_threads
    (thread_id, project_id, title, default_provider, provider_instance_id, runtime_mode,
     interaction_mode, created_at, updated_at, payload_json)
SELECT tid, 'project', 'Fixture', 'codex', 'codex', 'approval-required', 'default', stamp, stamp,
    json_object(
        'id', tid, 'projectId', 'project', 'title', 'Fixture',
        'createdBy', iif(relation = 'subagent', 'agent', 'user'),
        'creationSource', iif(relation = 'subagent', 'mcp', 'web'),
        'providerInstanceId', 'codex', 'modelSelection', json_object('provider', 'codex', 'model', 'test'),
        'runtimeMode', 'approval-required', 'interactionMode', 'default',
        'lineage', json_object('parentThreadId', parent, 'relationshipToParent', relation, 'rootThreadId', 'parent'),
        'createdAt', stamp, 'updatedAt', stamp, 'settledOverride', 'active',
        'settledAt', NULL, 'archivedAt', NULL, 'deletedAt', NULL, 'branch', NULL,
        'worktreePath', NULL, 'activeProviderThreadId', NULL, 'forkedFrom', NULL)
FROM fixture_threads, fixture_time;

CREATE TEMP TABLE fixture_messages (tid TEXT, idx INTEGER, actor TEXT, source TEXT, body TEXT);
INSERT INTO fixture_messages VALUES
    ('parent', 0, 'user', 'web', 'Read my project.'),
    ('parent', 1, 'user', 'mobile', 'Only read.'),
    ('parent', 2, 'agent', 'mcp', 'Relayed text.'),
    ('command%3Achild', 0, 'agent', 'mcp', 'Delegated job.');

INSERT INTO orchestration_v2_projection_messages
    (message_id, thread_id, role, streaming, created_at, updated_at, payload_json)
SELECT 'message-' || tid || idx, tid, 'user', 0, stamp, stamp,
    json_object(
        'id', 'message-' || tid || idx, 'threadId', tid, 'runId', NULL, 'nodeId', NULL,
        'role', 'user', 'createdBy', actor, 'creationSource', source, 'text', body,
        'attachments', json_array(), 'streaming', json('false'), 'createdAt', stamp, 'updatedAt', stamp)
FROM fixture_messages, fixture_time;

INSERT INTO orchestration_v2_projection_turn_items
    (turn_item_id, thread_id, ordinal, type, status, updated_at, payload_json)
SELECT 'item-' || tid || idx, tid, idx, 'user_message', 'completed', stamp,
    json_object(
        'id', 'item-' || tid || idx, 'threadId', tid, 'ordinal', idx, 'messageId', 'message-' || tid || idx,
        'type', 'user_message', 'status', 'completed', 'inputIntent', 'turn_start',
        'createdBy', actor, 'creationSource', source, 'text', body, 'attachments', json_array(),
        'runId', NULL, 'nodeId', NULL, 'providerThreadId', NULL, 'providerTurnId', NULL,
        'nativeItemRef', NULL, 'parentItemId', NULL, 'title', NULL,
        'startedAt', stamp, 'completedAt', stamp, 'updatedAt', stamp)
FROM fixture_messages, fixture_time;

INSERT OR REPLACE INTO orchestration_v2_turn_item_positions (thread_id, turn_item_id, ordinal)
SELECT tid, 'item-' || tid || idx, idx FROM fixture_messages;
INSERT OR REPLACE INTO orchestration_v2_projection_thread_item_counts (thread_id, item_count)
SELECT tid, count(*) FROM fixture_messages GROUP BY tid;
