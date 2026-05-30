import string
import secrets
import hashlib
import re

class PasswordAnalyzer:
    def __init__(self):
        # A mock database of previously used passwords.
        # We store these as SHA-256 hashes rather than plain text for security.
        self.password_history_hashes = set()

    def hash_password(self, password):
        """Hashes a password using SHA-256."""
        return hashlib.sha256(password.encode('utf-8')).hexdigest()

    def add_to_history(self, password):
        """Simulates saving a new password securely to the database."""
        self.password_history_hashes.add(self.hash_password(password))

    def check_strength(self, password):
        """Evaluates password strength based on length and complexity."""
        score = 0
        feedback = []

        # 1. Reuse/Uniqueness Check (Database integration)
        # We check the hash of the input against stored hashes.
        if self.hash_password(password) in self.password_history_hashes:
            return 0, ["CRITICAL RISK: You have used this password before. Never reuse passwords."]

        # 2. Length Check
        if len(password) >= 12:
            score += 2
        elif len(password) >= 8:
            score += 1
            feedback.append("Length is okay, but consider increasing to at least 12 characters.")
        else:
            feedback.append("Password is too short. Minimum recommended length is 8 characters.")

        # 3. Complexity Checks using Regular Expressions
        if re.search(r"[A-Z]", password):
            score += 1
        else:
            feedback.append("Add at least one uppercase letter.")

        if re.search(r"[a-z]", password):
            score += 1
        else:
            feedback.append("Add at least one lowercase letter.")

        if re.search(r"\d", password):
            score += 1
        else:
            feedback.append("Add at least one number.")

        if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
            score += 1
        else:
            feedback.append("Add at least one special character (e.g., !, @, #).")

        return score, feedback

    def suggest_password(self, length=16):
        """Generates a cryptographically secure random password."""
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
        
        while True:
            # secrets.choice is used instead of random.choice for cryptographic security
            password = ''.join(secrets.choice(alphabet) for _ in range(length))
            
            # Ensure the generated password actually meets all complexity requirements
            if (any(c.islower() for c in password) and
                any(c.isupper() for c in password) and
                any(c.isdigit() for c in password) and
                any(c in "!@#$%^&*()-_=+" for c in password)):
                return password

# --- Interactive Command Line Interface ---
if __name__ == "__main__":
    analyzer = PasswordAnalyzer()
    
    print("Welcome to the Password Strength Analyzer!")
    print("Type 'exit' or 'quit' to stop.\n")
    
    while True:
        # Ask the user for a password
        user_password = input("Enter a password to test: ")
        
        if user_password.lower() in ['exit', 'quit']:
            print("Goodbye!")
            break
            
        print("\n--- Results ---")
        score, feedback = analyzer.check_strength(user_password)
        
        print(f"Strength Score: {score}/6")
        
        if feedback:
            print("Feedback on how to improve:")
            for item in feedback:
                print(f" - {item}")
        
        if score < 6:
            print(f"\nSuggestion: Try a stronger alternative like -> {analyzer.suggest_password()}")
            
        print("-" * 20 + "\n")
        
        # Add the tested password to history to test the reuse warning on subsequent attempts
        analyzer.add_to_history(user_password)
