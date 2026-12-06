"""An embedded graph of the findings, in SQLite, and the saved queries over it.

Built fresh from the findings on every run, so there is no server to operate
and no state to migrate.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path

from pqc.finding import Finding

SCHEMA = """
CREATE TABLE asset (
    location TEXT PRIMARY KEY, type TEXT, name TEXT, environment TEXT,
    exposure TEXT, owner TEXT, fingerprint TEXT
);
CREATE TABLE finding (
    id TEXT PRIMARY KEY, location TEXT, collector TEXT, function TEXT, algorithm TEXT,
    key_size INTEGER, quantum_risk TEXT, confidence TEXT, not_after TEXT
);
CREATE TABLE edge (src TEXT, type TEXT, dst TEXT, PRIMARY KEY (src, type, dst));

-- Who depends on whom, whichever way the relation was recorded.
CREATE VIEW dependency AS
    SELECT src AS dependent, dst AS dependency, type FROM edge
     WHERE type IN ('depends_on', 'uses')
    UNION
    SELECT dst AS dependent, src AS dependency, type FROM edge
     WHERE type IN ('protects', 'runs_in');
"""

FINGERPRINT_PREFIX = "fingerprint:"
MAX_DEPTH = 20


class GraphError(Exception):
    pass


@dataclass(frozen=True)
class Query:
    description: str
    sql: str
    needs_asset: bool = False


QUERIES: dict[str, Query] = {
    "internet-classical-kex": Query(
        "Internet-exposed assets whose key exchange is classical only",
        """
        SELECT a.location AS location, f.algorithm AS algorithm, f.id AS finding
          FROM finding f JOIN asset a ON a.location = f.location
         WHERE f.function = 'key_exchange' AND f.quantum_risk = 'hndl'
           AND a.exposure = 'internet'
         ORDER BY a.location
        """,
    ),
    "long-lived-classical-certs": Query(
        "Certificates that expire after 2030 and are signed with RSA or ECDSA",
        """
        SELECT f.location AS location, f.algorithm AS algorithm, f.not_after AS not_after
          FROM finding f
         WHERE f.not_after >= '2031-01-01' AND f.quantum_risk = 'signature'
           AND f.algorithm IN ('RSA', 'ECDSA')
         ORDER BY f.not_after, f.location
        """,
    ),
    "depends-on": Query(
        "Everything that depends on an asset, directly or transitively (needs --asset)",
        # MAX_DEPTH is a constant in this module; the asset is a bound parameter.
        f"""
        WITH RECURSIVE reach(location, via, depth) AS (
            SELECT dependent, type, 1 FROM dependency WHERE dependency = :asset
            UNION
            SELECT d.dependent, d.type, reach.depth + 1
              FROM dependency d JOIN reach ON d.dependency = reach.location
             WHERE reach.depth < {MAX_DEPTH}
        )
        SELECT location, via, MIN(depth) AS depth
          FROM reach GROUP BY location ORDER BY depth, location
        """,
        needs_asset=True,
    ),
    "owners-by-risk": Query(
        "Owners ranked by number of findings at risk",
        """
        SELECT a.owner AS owner, COUNT(*) AS findings_at_risk
          FROM finding f JOIN asset a ON a.location = f.location
         WHERE f.quantum_risk IN ('hndl', 'signature', 'no_pqc_support')
         GROUP BY a.owner
         ORDER BY findings_at_risk DESC, a.owner
        """,
    ),
}


def build(findings: list[Finding], path: Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    db = sqlite3.connect(path)
    try:
        db.executescript(SCHEMA)
        for f in findings:
            cert = f.certificate
            db.execute(
                "INSERT OR IGNORE INTO asset VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    f.asset.location,
                    f.asset.type,
                    f.asset.name,
                    f.asset.environment,
                    f.enrichment.exposure,
                    f.enrichment.owner,
                    cert.fingerprint_sha256 if cert else None,
                ),
            )
            db.execute(
                "INSERT INTO finding VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    f.id,
                    f.asset.location,
                    f.collector,
                    f.crypto.function,
                    f.crypto.algorithm,
                    f.crypto.key_size,
                    f.crypto.quantum_risk,
                    f.confidence,
                    cert.not_after if cert else None,
                ),
            )
        for f in findings:
            for relation in f.relations:
                if relation.target.startswith(FINGERPRINT_PREFIX):
                    fingerprint = relation.target[len(FINGERPRINT_PREFIX) :]
                    targets = [
                        row[0]
                        for row in db.execute(
                            "SELECT location FROM asset WHERE fingerprint = ? AND location != ?",
                            (fingerprint, f.asset.location),
                        )
                    ]
                else:
                    targets = [relation.target]
                for target in targets:
                    db.execute(
                        "INSERT OR IGNORE INTO edge VALUES (?, ?, ?)",
                        (f.asset.location, relation.type, target),
                    )
        db.commit()
    finally:
        db.close()


def run_query(path: Path, name: str, asset: str | None = None) -> tuple[list[str], list[tuple]]:
    query = QUERIES.get(name)
    if query is None:
        raise GraphError(f"unknown query {name!r} (available: {', '.join(QUERIES)})")
    if query.needs_asset and not asset:
        raise GraphError(f"query {name!r} needs --asset LOCATION")
    path = Path(path)
    if not path.is_file():
        raise GraphError(f"graph {path} not found")
    db = sqlite3.connect(path)
    try:
        cursor = db.execute(query.sql, {"asset": asset} if query.needs_asset else {})
        columns = [column[0] for column in cursor.description]
        return columns, cursor.fetchall()
    finally:
        db.close()
