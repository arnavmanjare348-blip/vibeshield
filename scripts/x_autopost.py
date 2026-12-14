import json
import os
import sys
from pathlib import Path
import tweepy
QUEUE_PATH = Path("scripts/x_queue.json")
def main() -> None:
if not QUEUE_PATH.exists():
print("Queue file not found.")
sys.exit(1)
queue = json.loads(QUEUE_PATH.read_text(encoding="utf-8"))
next_item = next((item for item in queue if not item.get("posted")), None)
if not next_item:
print("All 7 days in x_queue.json have already been posted!")
return
client = tweepy.Client(
consumer_key=os.environ["X_API_KEY"],
consumer_secret=os.environ["X_API_SECRET"],
access_token=os.environ["X_ACCESS_TOKEN"],
access_token_secret=os.environ["X_ACCESS_SECRET"],
)
main_res = client.create_tweet(text=next_item["main"])
tweet_id = main_res.data["id"]
print(f"Posted Day {next_item['day']} main tweet: https://x.com/i/status/{tweet_id}")
reply_res = client.create_tweet(
text=next_item["reply"],
in_reply_to_tweet_id=tweet_id,
)
print(f"Posted Day {next_item['day']} reply: https://x.com/i/status/{reply_res.data['id']}")
next_item["posted"] = True
QUEUE_PATH.write_text(json.dumps(queue, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
if name == "main":
main()
