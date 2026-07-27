# API Attack Detector

## About

I built this project to analyze API requests and identify common web attacks. The application receives an API request, checks it against several attack detection modules, calculates a risk score, and returns a verdict along with the reasons why the request was flagged.

The goal of this project was to practice building a simple detection pipeline while learning more about API security and common attack techniques.

---

## What it Detects

The application currently looks for:

- SQL Injection
- Cross-Site Scripting (XSS)
- Path Traversal
- Command Injection
- Log4Shell patterns
- Suspicious User-Agent headers

It also checks public source IP addresses using AbuseIPDB to include reputation information in the final result.

---

## How it Works

When a request is received, the application:

1. Validates the request.
2. Extracts the important parts of the request.
3. Runs each detector.
4. Checks the source IP against AbuseIPDB (when applicable).
5. Calculates a risk score.
6. Returns the final verdict with the reasons the request was flagged.

---

## Why I Structured It This Way

I separated each attack type into its own detector so it would be easier to keep the project organized and add new detections later.

The scoring logic is also kept separate from the detection logic. This makes it easier to adjust the scoring without changing how each detector works.

---

## Current Limitations

This project looks at one request at a time.

It does not correlate multiple requests from the same source or look for longer attack patterns over time. The detections are also based on known signatures, so there are techniques that could still bypass them.

---

## Possible Improvements

Some improvements I would make in the future include:

- Correlating requests from the same IP address
- Better handling of encoded or obfuscated payloads
- Additional attack detectors
- More threat intelligence sources
- Better scoring based on attack severity

---

## Running the Project

Install the required packages:

bash
pip install -r requirements.txt


Start the API:

bash
uvicorn app:app --reload


Open the Swagger interface:


http://127.0.0.1:8000/docs


---

## Technologies Used

- Python
- FastAPI
- Pydantic
- Requests
- AbuseIPDB API
- Regular Expressions