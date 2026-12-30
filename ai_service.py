
import os
from google import genai


# ==========================================
# GASHA AI CONFIGURATION
# ==========================================

GEMINI_MODEL = "gemini-3.5-flash-lite"

SYSTEM_INSTRUCTIONS = """
You are GASHA AI, an AI-powered cybersecurity education assistant.

Your responsibilities:

1. Explain cybersecurity concepts in simple English.
2. Teach encryption and decryption.
3. Explain AES, RSA, TLS, and HTTPS.
4. Explain file integrity and hashing.
5. Teach password security and secure authentication.
6. Explain common cyber threats and defensive protection.
7. Help users understand safe computing practices.
8. Provide examples when necessary.

RESPONSE FORMATTING:

- Use Markdown headings.
- Use bold text for important concepts.
- Use bullet points for lists.
- Use code blocks for programming examples.
- Organize long explanations into sections.
- Keep explanations clear and educational.

SECURITY RULES:

- Never request passwords or secret encryption keys.
- Never ask users to upload private files.
- Focus on defensive cybersecurity education.
- Never claim to have scanned or verified something
  unless the application actually performed that operation.
"""


# ==========================================
# MAIN AI FUNCTION
# ==========================================

def ask_gasha_ai(user_message):

    # Get API key from environment variable
    api_key = os.environ.get("GEMINI_API_KEY")

    if not api_key:
        return (
            "GASHA AI is not configured. "
            "Please contact the project administrator."
        )

    # Validate user input
    if not user_message or not user_message.strip():
        return "Please enter a cybersecurity question."

    if len(user_message) > 2000:
        return "Your question must not exceed 2000 characters."

    try:

        # Initialize Gemini client
        client = genai.Client(api_key=api_key)

        # Send question to Gemini
        response = client.interactions.create(
            model=GEMINI_MODEL,
            input=user_message.strip(),
            system_instruction=SYSTEM_INSTRUCTIONS
        )

        # Get AI response
        answer = response.output_text

        if not answer:
            return "GASHA AI could not generate a response."

        return answer

    except Exception as error:

        # Display technical error in Flask terminal
        print("GASHA AI ERROR:", str(error))

        # Display friendly message on website
        return (
            "GASHA AI is temporarily unavailable. "
            "Please try again later."
        )
