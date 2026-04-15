# Cybershield AI Detection

Cybershield AI Detection is a beginner-friendly full-stack project for college submission.  
It includes:

- ML-based spam detection (multi-field)
- User authentication (signup/login/logout)
- Per-user scan dashboard
- Real-time security chatbot (offline rule-based retrieval)

## Features

- Multi-field scan inputs: email ID, sender email, subject, message, URL
- Overall spam/safe verdict plus per-field breakdown
- Per-user stats:
  - total scans
  - total spam
  - total safe
- Recent scans panel
- Authentication using Flask sessions + SQLite + password hashing
- Real-time chatbot via `/api/chat` for phishing safety guidance

## Tech Stack

- Backend: Python, Flask, SQLite
- ML: scikit-learn (TF-IDF + Multinomial Naive Bayes)
- Frontend: HTML, CSS, vanilla JavaScript

## Project Structure

```text
spam-email-detection/
├── app.py
├── chatbot.py
├── chatbot_knowledge.json
├── generate_dataset.py
├── train_model.py
├── spam.csv
├── model.pkl
├── vectorizer.pkl
├── cybershield.db
├── templates/
│   ├── index.html
│   ├── login.html
│   └── signup.html
└── static/
    └── style.css
```

## Setup

1. Install dependencies

```bash
pip install -r requirements.txt
```

2. (Recommended) Build larger balanced dataset

```bash
python generate_dataset.py
```

3. Train model

```bash
python train_model.py
```

4. Run app

```bash
python app.py
```

5. Open in browser

```text
http://127.0.0.1:5000
```

## Demo Flow (for viva/submission)

1. Create a new account (signup)
2. Login to dashboard
3. Run 2 spam and 2 safe scans
4. Show stats changing in real time
5. Ask chatbot:
   - "How do I identify phishing?"
   - "Is this link suspicious?"
   - "What should I do if I shared OTP?"

## API Endpoints

- `POST /predict` -> run spam detection
- `GET /api/stats` -> current logged-in user's stats
- `POST /api/chat` -> chatbot reply `{intent, confidence, reply}`

## Notes

- This is a development build for educational use.
- Set `SECRET_KEY` environment variable in production.
