"""
Train spam classifier. Run `python generate_dataset.py` first for a large dataset,
or use existing spam.csv.

Outputs: model.pkl, vectorizer.pkl
"""
import pickle

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB

# Load dataset
data = pd.read_csv("spam.csv", encoding="utf-8")

# Normalize labels: ham = safe, spam = spam (handles HAM, Ham, etc.)
data["label"] = data["label"].astype(str).str.strip().str.lower()
data = data[data["label"].isin(["ham", "spam"])]
data["text"] = data["text"].astype(str).str.strip()
data = data[data["text"].str.len() > 0]
data = data.drop_duplicates(subset=["text", "label"])

X = data["text"]
y = data["label"]

if len(y.unique()) < 2:
    raise SystemExit(
        "Dataset must contain both 'ham' and 'spam' labels. Run generate_dataset.py"
    )

# TF-IDF + word pairs works better than raw counts for short text
vectorizer = TfidfVectorizer(
    max_features=8000,
    ngram_range=(1, 2),
    min_df=1,
    max_df=0.95,
    stop_words="english",
    sublinear_tf=True,
)

X_vectorized = vectorizer.fit_transform(X)

X_train, X_test, y_train, y_test = train_test_split(
    X_vectorized,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y,
)

# Slightly smoothed NB — helps with rare words
model = MultinomialNB(alpha=0.1)
model.fit(X_train, y_train)

y_pred = model.predict(X_test)

accuracy = accuracy_score(y_test, y_pred)
print("Model Accuracy:", round(accuracy * 100, 2), "%")
print("\nClassification report:\n")
print(classification_report(y_test, y_pred, digits=3))

with open("model.pkl", "wb") as f:
    pickle.dump(model, f)
with open("vectorizer.pkl", "wb") as f:
    pickle.dump(vectorizer, f)

print("\nSaved model.pkl and vectorizer.pkl")
