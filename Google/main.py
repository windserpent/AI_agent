"""
Google Security Log Analyzer
Analyzes security log files for suspicious activity
using the Google ADK with the Gemini model.
"""

import os
import sys
import json
import asyncio
from datetime import datetime

from dotenv import load_dotenv
from google.adk.agents import Agent
from google.adk.runners import InMemoryRunner
from google.genai import types

# Load environment variables from .env file.
# Expects GOOGLE_API_KEY to be set.
load_dotenv()

SYSTEM_PROMPT = (
    "You are a security log analyst. You will receive raw security log "
    "data. Analyze the log entries and identify any that appear suspicious "
    "or anomalous. For each suspicious entry, explain what makes it "
    "suspicious. At the end, provide a brief summary of your findings "
    "including how many total entries were reviewed and how many were "
    "flagged. Keep your analysis concise and focused on actionable "
    "findings. Output only ASCII characters."
)


async def analyze_logs(log_file_path):
    """Read a log file and send it to Gemini via the ADK for analysis."""

    # Read the log file.
    if not os.path.exists(log_file_path):
        print(f"Error: File not found: {log_file_path}")
        sys.exit(1)

    with open(log_file_path, "r", encoding="utf-8") as f:
        log_data = f.read()

    if not log_data.strip():
        print("Error: Log file is empty.")
        sys.exit(1)

    entry_count = len(log_data.strip().splitlines())
    print(f"Reading {entry_count} log entries from: {log_file_path}")
    print("Sending to Gemini for analysis...")
    print()

    # Define the ADK agent.
    log_analyzer_agent = Agent(
        name="security_log_analyzer",
        model="gemini-2.5-flash",
        instruction=SYSTEM_PROMPT,
        description="An agent that analyzes security logs for suspicious activity.",
    )

    # Create a runner and session.
    runner = InMemoryRunner(agent=log_analyzer_agent, app_name="log_analyzer")
    session = await runner.session_service.create_session(
        app_name="log_analyzer", user_id="analyst"
    )

    # Build the user message with the log data.
    user_message = (
        f"Here are the log entries to analyze:\n\n"
        f"{log_data}"
    )

    # Send the message to the agent and collect the response.
    content = types.Content(
        role="user",
        parts=[types.Part.from_text(text=user_message)]
    )

    events = runner.run(
            user_id="analyst",
            session_id=session.id,
            new_message=content,
        )
    analysis_text = ""
    for event in events:
            if event.is_final_response() and event.content and event.content.parts:
                for part in event.content.parts:
                    if part.text:
                        analysis_text += part.text

    if not analysis_text:
        print("Error: No analysis was returned from Gemini.")
        sys.exit(1)

    # Print the analysis to the terminal.
    print("=== Google ADK Security Log Analysis ===")
    print()
    print(analysis_text)
    print()

    # Write results to output JSON.
    output_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "output")
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, "google_results.json")

    results = {
        "platform": "Google ADK",
        "model": "Gemini 2.5 Flash",
        "log_file": os.path.basename(log_file_path),
        "entries_analyzed": entry_count,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "findings": analysis_text
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    print(f"Results saved to: {output_path}")


def main():
    """Entry point. Expects a log file path as a command line argument."""

    if len(sys.argv) != 2:
        print("Usage: python main.py <path_to_log_file>")
        print("Example: python main.py ../sample_logs/auth_log_sample.txt")
        sys.exit(1)

    log_file_path = sys.argv[1]
    asyncio.run(analyze_logs(log_file_path))


if __name__ == "__main__":
    main()
