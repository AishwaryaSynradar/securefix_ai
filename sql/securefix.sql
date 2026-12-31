-- SecureFix SQL version 1
-- Tables, constraints, and reusable queries. Application code executes these
-- statements through a MySQL driver. No ORM is used.

-- init
CREATE TABLE IF NOT EXISTS sources (
    id BIGINT NOT NULL AUTO_INCREMENT,
    repo VARCHAR(255) NOT NULL,
    url VARCHAR(512) NOT NULL,
    visibility VARCHAR(32) NOT NULL,
    branch VARCHAR(255) NULL,
    fixing_branch VARCHAR(255) NULL,
    github_token VARCHAR(512) NULL,
    github_api_url VARCHAR(255) NULL,
    default_branch VARCHAR(255) NULL,
    validation_status VARCHAR(32) NULL,
    validated_at TIMESTAMP NULL,
    operation_id VARCHAR(191) NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (repo),
    UNIQUE KEY uq_sources_id (id),
    UNIQUE KEY uq_sources_operation (operation_id)
);

CREATE TABLE IF NOT EXISTS app_settings (
    setting_key VARCHAR(64) NOT NULL,
    setting_value VARCHAR(255) NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (setting_key)
);

CREATE TABLE IF NOT EXISTS retrieval_sessions (
    session_id VARCHAR(64) NOT NULL,
    operation_id VARCHAR(191) NOT NULL,
    repo VARCHAR(255) NOT NULL,
    requested_ref VARCHAR(255) NOT NULL,
    status VARCHAR(64) NOT NULL,
    analysis_id BIGINT NULL,
    artifact_path VARCHAR(1024) NOT NULL,
    persistence_complete TINYINT(1) NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (session_id),
    UNIQUE KEY uq_retrieval_operation (operation_id)
);

CREATE TABLE IF NOT EXISTS findings (
    session_id VARCHAR(64) NOT NULL,
    alert_number INT NOT NULL,
    repo VARCHAR(255) NOT NULL,
    instance_ref VARCHAR(255) NOT NULL,
    analysis_id BIGINT NULL,
    operation_id VARCHAR(191) NOT NULL,
    PRIMARY KEY (session_id, alert_number),
    UNIQUE KEY uq_findings_operation (operation_id)
);

CREATE TABLE IF NOT EXISTS remediation_runs (
    run_id VARCHAR(64) NOT NULL,
    operation_id VARCHAR(191) NOT NULL,
    repo VARCHAR(255) NOT NULL,
    ref_name VARCHAR(255) NOT NULL,
    json_path VARCHAR(1024) NOT NULL,
    persistence_complete TINYINT(1) NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (run_id),
    UNIQUE KEY uq_runs_operation (operation_id)
);

CREATE TABLE IF NOT EXISTS write_failures (
    operation_id VARCHAR(191) NOT NULL,
    kind VARCHAR(64) NOT NULL,
    artifact_path VARCHAR(1024) NOT NULL,
    error_text VARCHAR(1024) NOT NULL,
    reconciled TINYINT(1) NOT NULL DEFAULT 0,
    PRIMARY KEY (operation_id)
);

-- name: upsert_source
INSERT INTO sources (repo, url, visibility, operation_id)
VALUES (%s, %s, %s, %s)
ON DUPLICATE KEY UPDATE url = VALUES(url), visibility = VALUES(visibility), operation_id = VALUES(operation_id);

-- name: list_sources
SELECT id, repo, url, visibility, branch, fixing_branch, github_token, github_api_url, default_branch, validation_status, validated_at, updated_at
FROM sources
ORDER BY repo;

-- name: get_source
SELECT id, repo, url, visibility, branch, fixing_branch, github_token, github_api_url, default_branch, validation_status, validated_at, updated_at
FROM sources
WHERE id = %s;

-- name: get_source_by_repo
SELECT id, repo, url, visibility, branch, fixing_branch, github_token, github_api_url, default_branch, validation_status, validated_at, updated_at
FROM sources
WHERE repo = %s;

-- name: insert_source
INSERT INTO sources (repo, url, visibility, branch, fixing_branch, github_token, github_api_url, default_branch, validation_status, validated_at, operation_id)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);

-- name: update_source
UPDATE sources
SET url = %s, visibility = %s, branch = %s, fixing_branch = %s, github_token = %s, github_api_url = %s, default_branch = %s, validation_status = %s, validated_at = %s
WHERE id = %s;

-- name: mark_source_validated
UPDATE sources
SET url = %s, visibility = %s, validation_status = %s, validated_at = %s
WHERE id = %s;

-- name: add_fixing_branch
ALTER TABLE sources ADD COLUMN fixing_branch VARCHAR(255) NULL;

-- name: add_github_token
ALTER TABLE sources ADD COLUMN github_token VARCHAR(512) NULL;

-- name: add_github_api_url
ALTER TABLE sources ADD COLUMN github_api_url VARCHAR(255) NULL;

-- name: delete_source
DELETE FROM sources WHERE id = %s;

-- name: get_setting
SELECT setting_value FROM app_settings WHERE setting_key = %s;

-- name: upsert_setting
INSERT INTO app_settings (setting_key, setting_value)
VALUES (%s, %s)
ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value);

-- name: delete_findings_for_repo
DELETE FROM findings WHERE repo = %s;

-- name: delete_retrievals_for_repo
DELETE FROM retrieval_sessions WHERE repo = %s;

-- name: delete_runs_for_repo
DELETE FROM remediation_runs WHERE repo = %s;

-- name: upsert_retrieval
INSERT INTO retrieval_sessions
    (session_id, operation_id, repo, requested_ref, status, analysis_id, artifact_path, persistence_complete)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
ON DUPLICATE KEY UPDATE status = VALUES(status), analysis_id = VALUES(analysis_id),
    artifact_path = VALUES(artifact_path), persistence_complete = VALUES(persistence_complete);

-- name: upsert_finding
INSERT INTO findings (session_id, alert_number, repo, instance_ref, analysis_id, operation_id)
VALUES (%s, %s, %s, %s, %s, %s)
ON DUPLICATE KEY UPDATE instance_ref = VALUES(instance_ref), analysis_id = VALUES(analysis_id);

-- name: upsert_run
INSERT INTO remediation_runs (run_id, operation_id, repo, ref_name, json_path, persistence_complete)
VALUES (%s, %s, %s, %s, %s, %s)
ON DUPLICATE KEY UPDATE json_path = VALUES(json_path), persistence_complete = VALUES(persistence_complete);

-- name: upsert_failure
INSERT INTO write_failures (operation_id, kind, artifact_path, error_text, reconciled)
VALUES (%s, %s, %s, %s, 0)
ON DUPLICATE KEY UPDATE error_text = VALUES(error_text), reconciled = 0;

-- name: mark_failure_reconciled
UPDATE write_failures SET reconciled = 1 WHERE operation_id = %s;

-- name: list_retrievals
SELECT session_id, repo, requested_ref, status, analysis_id, artifact_path, persistence_complete, created_at
FROM retrieval_sessions
ORDER BY created_at DESC;

-- name: list_runs
SELECT run_id, repo, ref_name, json_path, persistence_complete, created_at
FROM remediation_runs
ORDER BY created_at DESC;

-- name: list_open_failures
SELECT operation_id, kind, artifact_path, error_text
FROM write_failures
WHERE reconciled = 0;

-- name: list_findings
SELECT session_id, alert_number, repo, instance_ref, analysis_id, operation_id
FROM findings;

-- name: list_failures
SELECT operation_id, kind, artifact_path, error_text, reconciled
FROM write_failures;
