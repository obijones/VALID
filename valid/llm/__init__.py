"""Claude client layer (Phase 1).

The deterministic pipeline (collect, enrich, score, report) does not depend on
this package: it reads its own configuration from config/llm.yaml and is loaded
only when model work runs, so the pipeline keeps working when no credentials or
credit are available.
"""
