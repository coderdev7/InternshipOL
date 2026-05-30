import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.metrics import accuracy_score, classification_report
from sklearn.pipeline import make_pipeline

# ---------------------------------------------------------
# 1. Prepare the Data
# ---------------------------------------------------------
# We are using a small mock dataset here. 
# In reality, you would load a CSV using pd.read_csv('phishing_data.csv')
data = {
    'email_text': [
        "URGENT: Your bank account has been locked. Verify your identity immediately.",
        "Hey team, don't forget the meeting at 3 PM today. See you there.",
        "Win a free iPhone now! Click the link below to claim your prize.",
        "Can we reschedule our lunch for tomorrow? Let me know.",
        "Congratulations! You've been selected for a $1000 Amazon gift card.",
        "Please find the attached Q3 financial invoice for the software services."
    ],
    'label': [1, 0, 1, 0, 1, 0] # 1 = Phishing, 0 = Legitimate
}
df = pd.DataFrame(data)

# ---------------------------------------------------------
# 2. Split the Data
# ---------------------------------------------------------
# Split into training and testing sets (80% train, 20% test)
X_train, X_test, y_train, y_test = train_test_split(
    df['email_text'], 
    df['label'], 
    test_size=0.33, 
    random_state=42
)

# ---------------------------------------------------------
# 3. Build the Machine Learning Pipeline
# ---------------------------------------------------------
# A pipeline strings together the text vectorizer and the classifier
model = make_pipeline(
    # TfidfVectorizer converts text to a matrix of TF-IDF features
    # stop_words='english' removes common words like 'the', 'is', 'in'
    TfidfVectorizer(stop_words='english'), 
    
    # MultinomialNB is a great baseline algorithm for text classification
    MultinomialNB() 
)

# ---------------------------------------------------------
# 4. Train the Model
# ---------------------------------------------------------
model.fit(X_train, y_train)

# ---------------------------------------------------------
# 5. Evaluate the Model
# ---------------------------------------------------------
predictions = model.predict(X_test)

print(f"Accuracy: {accuracy_score(y_test, predictions):.2f}\n")
print("--- Classification Report ---")
print(classification_report(y_test, predictions, target_names=['Legitimate', 'Phishing']))

# ---------------------------------------------------------
# 6. Make Predictions on New Emails
# ---------------------------------------------------------
new_emails = [
    "Dear user, your password expires in 24 hours. Click here to reset: http://malicious-link.com",
    "Hey, did you get the notes from yesterday's lecture?"
]

print("\n--- Testing New Emails ---")
for email in new_emails:
    prediction = model.predict([email])[0]
    result = "Phishing" if prediction == 1 else "Legitimate"
    print(f"[{result}] - {email}")
