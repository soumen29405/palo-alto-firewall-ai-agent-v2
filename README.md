# Palo Alto Firewall AI Agent — V2

LLM-assisted advisory security analysis of local PAN-OS XML rule exports. Separate prototype from V1; does not include live API integration.

## Workflow

Local XML export → deterministic broad-allow detector → redacted findings → optional LLM review → human review.

## Run

Python 3.10+:

```bash
python agent.py sample_rules.xml
python -m unittest discover -s tests
```

Optional OpenAI review:

```bash
python -m pip install -r requirements.txt
# Set OPENAI_API_KEY and ALLOW_EXTERNAL_LLM=yes in your environment
python agent.py sample_rules.xml --llm
```

Only generic severity and reason fields are sent to the model; rule names and raw XML stay local. Obtain organizational authorization before using external AI services. Model output is untrusted advisory text and must be reviewed.

## Limitations

Only detects explicit `any` source, destination and application in allow rules. Does not expand objects, analyze rule ordering, disabled rules, Panorama, NAT, logs, or validate actual exposure. No live firewall connection, configuration changes, approval system, or persistence. Offline tests passed; live LLM integration not tested.
