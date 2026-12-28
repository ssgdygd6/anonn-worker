#!/bin/sh
while true; do
  python3 main.py
  echo "main.py exited, restarting in 2s..."
  sleep 2
done
