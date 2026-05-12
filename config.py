import os
from dotenv import load_dotenv

load_dotenv()

GROQ_API_KEY   = os.environ.get("GROQ_API_KEY", "")
GROQ_MODEL     = "llama-3.1-8b-instant"
DEFAULT_THREADS  = 5
DEFAULT_TIMEOUT  = 10
DEFAULT_DELAY    = 0.0
MAX_THREADS      = 50
LOG_DIR    = "logs"
REPORT_DIR = "reports"
