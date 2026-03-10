"""
Claude Security Log Analyzer
Analyzes security log files for suspicious activity using the Claude Agent SDK.
"""

import os
import sys
import json
import asyncio
from datetime import datetime

from dotenv import load_dotenv
from claude_agent_sdk import query, ClaudeAgentOptions, ResultMessage

# Load environment variables from .env file.
# Expects ANTHROPIC_API_KEY to be set.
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
    """Read a log file and send it to Claude for analysis."""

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
    print("Sending to Claude for analysis...")
    print()

    # Build the prompt with the log data.
    prompt = (
        f"{SYSTEM_PROMPT}\n\n"
        f"Here are the log entries to analyze:\n\n"
        f"{log_data}"
    )

    # Send to Claude via the Agent SDK.
    analysis_text = ""
    async for message in query(
        prompt=prompt,
        options=ClaudeAgentOptions(
            allowed_tools=[]
        )
    ):
        if isinstance(message, ResultMessage):
            analysis_text = message.result

    if not analysis_text:
        print("Error: No analysis was returned from Claude.")
        sys.exit(1)

    # Print the analysis to the terminal.
    print("=== Claude Security Log Analysis ===")
    print()
    print(analysis_text)
    print()

    # Write results to output JSON.
    output_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "output")
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, "claude_results.json")

    results = {
        "platform": "Claude Agent SDK",
        "model": "Claude Sonnet 4.5",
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
