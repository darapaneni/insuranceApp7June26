# SafeInsure AI — Claims Processing Assistant

AI-powered insurance claims chatbot built with Streamlit + GPT-4o-mini.

## Features
- **Claims Analysis**: Coverage checks, eligibility verification, document completeness
- **Layered Security**: Input blocklists, prompt injection detection, PII redaction
- **Audit Logging**: Every query logged with security verdicts
- **Multi-Claim Support**: Switch between active claims in sidebar
- **Quick Actions**: One-click coverage check, missing docs, eligibility analysis

## Run Locally
```bash
pip install -r requirements.txt
streamlit run app.py
```

## Deploy to Streamlit Cloud
1. Push to GitHub
2. Go to [share.streamlit.io](https://share.streamlit.io)
3. Connect repo → Select `app.py` → Deploy

## API Key
Enter your OpenAI API key in the sidebar. The key is never stored.
