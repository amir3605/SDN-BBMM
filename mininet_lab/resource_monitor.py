# Project author: Seyed Amirhossein Moosavi
# ORCID: https://orcid.org/0009-0008-9578-2215
# Email: amirhousein.mousavi@iau.ac.ir; msaviamir@gmal.com
"""Sample one Linux process. CPU percent is relative to one logical CPU."""
import csv
import os
import threading
import time
from pathlib import Path


class ProcessMonitor:
    def __init__(self, pid, output, interval=1.0):
        self.pid = pid
        self.output = Path(output)
        self.interval = interval
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.stopping.set()
        self.thread.join(timeout=3)

    def _run(self):
        previous = None
        ticks_per_second = os.sysconf('SC_CLK_TCK')
        with self.output.open('x', encoding='utf-8', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['timestamp_unix_ns', 'monotonic_ns', 'pid', 'cpu_percent_one_core', 'rss_bytes'])
            while not self.stopping.is_set():
                try:
                    stat = Path('/proc/{}/stat'.format(self.pid)).read_text()
                    fields = stat[stat.rfind(')')+2:].split()
                    ticks = int(fields[11]) + int(fields[12])
                    rss = int(fields[21]) * os.sysconf('SC_PAGE_SIZE')
                    now = time.monotonic_ns()
                    cpu = '' if previous is None or now <= previous[0] else (ticks-previous[1])*1e11/(ticks_per_second*(now-previous[0]))
                    writer.writerow([time.time_ns(), now, self.pid, cpu, rss])
                    f.flush()
                    previous = now, ticks
                except (OSError, ValueError, IndexError):
                    break
                self.stopping.wait(self.interval)
