namespace NetWatch.Data;

public sealed partial class Database
{
    private const string TrustSchema = """
        ALTER TABLE alerts ADD COLUMN tier INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE alerts ADD COLUMN families_json TEXT NOT NULL DEFAULT '[]';
        ALTER TABLE alerts ADD COLUMN verdict_text TEXT NOT NULL DEFAULT 'Observed before evidence grading';
        ALTER TABLE alerts ADD COLUMN learning INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE alerts ADD COLUMN preliminary INTEGER NOT NULL DEFAULT 0;
        CREATE INDEX ix_alert_grading ON alerts(learning,tier,updated_ms);
        CREATE TABLE learning_state(id INTEGER PRIMARY KEY CHECK(id=1),start_ms INTEGER,end_ms INTEGER,
          status TEXT,extended_days INTEGER,ramp_until INTEGER);
        CREATE TABLE review_items(id INTEGER PRIMARY KEY,kind TEXT,subject_key TEXT,facts_json TEXT,status TEXT,
          UNIQUE(kind,subject_key));
        CREATE TABLE trust_decisions(id INTEGER PRIMARY KEY,ts_ms INTEGER,source TEXT,catalog_entry_id TEXT,
          process_constraint_json TEXT,dest_match_json TEXT,decision TEXT,expires_ms INTEGER,note TEXT,
          revoked_ms INTEGER,scope TEXT NOT NULL);
        CREATE INDEX ix_decision_scope ON trust_decisions(scope,ts_ms);
        CREATE TABLE suppressed_log(day TEXT,detector TEXT,decision_id TEXT,count INTEGER,
          PRIMARY KEY(day,detector,decision_id)) WITHOUT ROWID;
        CREATE TABLE interruptions(day TEXT PRIMARY KEY,count INTEGER,digest INTEGER DEFAULT 0);
        CREATE TABLE trust_catalog(version INTEGER PRIMARY KEY,body BLOB,manifest BLOB,signature BLOB);
        ALTER TABLE seen_pairs ADD COLUMN needs_review INTEGER NOT NULL DEFAULT 0;
        CREATE INDEX ix_dns_proof ON dns_events(process_instance_id,qname COLLATE NOCASE,ts_ms);
        CREATE TRIGGER health_cap AFTER INSERT ON health_log BEGIN
            DELETE FROM health_log WHERE id<=new.id-500;
        END;
        DELETE FROM health_log WHERE id <= (SELECT MAX(id)-500 FROM health_log);
        """;
}
