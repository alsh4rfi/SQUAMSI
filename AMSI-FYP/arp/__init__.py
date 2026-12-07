"""AMSI Research & Evaluation Platform — integrated platform package.

Layering (see docs/UPDATED_ARCHITECTURE.md):

    paths, db            storage and schema
    catalog              experiment / sensor / profile definitions
    parsing, ingest      raw lab artefacts -> normalised events + observations
    correlation          process trees, cross-sensor links, sequences
    detection            Sigma evaluator and four-tier rule engine
    stats                metrics, confidence intervals, significance tests
    analysis             scoring: executions x sensors -> outcomes, versioned
    variants             observation-profile emulation and comparison
    evidence, reports    reproducibility packages and generated reports
    pipeline             background jobs with recorded stages
    live                 opt-in local event-channel collector

Nothing in this package executes, generates or describes an AMSI bypass.
"""

__version__ = "2.0.0"
ANALYSIS_VERSION = "2.0.0"
SCHEMA_VERSION = 2
