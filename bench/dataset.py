"""Deterministic TinyStories BPE micro-shard dataset builder & memmap batch loader.

Supports:
  1. Downloading real TinyStories text from HuggingFace (`roneneldan/TinyStories`)
     into `bench/data/tinystories_raw.txt` with an automatic deterministic local
     story-corpus fallback when offline.
  2. Training & caching a deterministic 4096-vocab byte-level BPE tokenizer
     (`bench/data/bpe_4096.json`) with zero external tokenizer dependencies.
  3. Tokenizing into contiguous `uint16` binary shards (`train_tokens.bin`,
     `val_tokens.bin`, default 5M tokens, configurable up to 20M+ tokens) and
     exposing a `DyLUWorker`-compatible `(dataset_offset, token_count) -> (x, y)`
     micro-shard batch loader.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import pathlib
import random
import re
import time
import urllib.request

import numpy as np
import torch

TINYSTORIES_VALID_URL = (
    "https://huggingface.co/datasets/roneneldan/TinyStories/resolve/main/"
    "TinyStoriesV2-GPT4-valid.txt"
)
EOT_TOKEN_ID = 256
WORD_RE = re.compile(r"\s?[A-Za-z]+|\s?[0-9]+|\s?[^\sA-Za-z0-9]+|\s+")


def _generate_fallback_tinystories(target_chars: int, seed: int = 2026) -> str:
    """Deterministic linguistically rich children's-story corpus fallback for offline runs."""
    rng = random.Random(seed)
    names = [
        "Lily", "Tom", "Mia", "Ben", "Sam", "Nora", "Leo", "Emma", "Max", "Zoe",
        "Owen", "Ruby", "Noah", "Ella", "Jack", "Maya", "Luke", "Aria", "Finn", "Ivy",
    ]
    animals = [
        "little puppy", "fluffy kitten", "spotted bunny", "blue bird", "tiny turtle",
        "clever fox", "brown bear", "golden duck", "gray squirrel", "happy frog",
    ]
    places = [
        "sunny garden", "quiet meadow", "big red barn", "blue pond", "tall oak tree",
        "cozy kitchen", "sandy beach", "green park", "wooden bridge", "flower hill",
    ]
    objects = [
        "shiny pebble", "red balloon", "painted kite", "warm blanket", "wooden boat",
        "brass key", "sweet apple", "tiny bell", "paper crown", "striped ball",
    ]
    actions = [
        "searched carefully behind the bushes",
        "laughed and clapped with delight",
        "built a small shelter out of twigs",
        "shared a crunchy snack under the shade",
        "followed the winding dirt path",
        "listened to the soft wind in the leaves",
        "splashed gently near the cool water",
        "painted bright stars on a flat stone",
    ]
    feelings = ["happy", "proud", "curious", "brave", "gentle", "grateful", "calm", "excited"]
    lessons = [
        "Helping a friend makes every adventure brighter.",
        "Patience and kindness always find a way home.",
        "Sharing small treasures brings the biggest smiles.",
        "Listening closely helps solve even tricky problems.",
        "Trying again with a smile turns mistakes into fun.",
    ]

    parts: list[str] = []
    total = 0
    while total < target_chars:
        n1, n2 = rng.sample(names, 2)
        ani = rng.choice(animals)
        pl1, pl2 = rng.sample(places, 2)
        obj = rng.choice(objects)
        act1, act2 = rng.sample(actions, 2)
        f1, f2 = rng.sample(feelings, 2)
        les = rng.choice(lessons)
        story = (
            f"Once upon a time, {n1} went to the {pl1} with a {ani}. "
            f"{n1} was very {f1} to find a {obj} lying near the grass. "
            f"\"Look, {n2}!\" called {n1}. \"Let us see what we can do with this {obj}.\" "
            f"Together, {n1} and {n2} {act1}, and the {ani} hopped right beside them. "
            f"Soon the sky turned warm and golden over the {pl2}. "
            f"They {act2} until it was time to walk home for dinner. "
            f"Before bed, {n1} felt {f2} and whispered, \"{les}\"\n<|endoftext|>\n"
        )
        parts.append(story)
        total += len(story)
    return "".join(parts)


def ensure_raw_corpus(
    data_dir: pathlib.Path,
    min_chars: int = 24_000_000,
    allow_download: bool = True,
) -> tuple[pathlib.Path, str]:
    """Ensure a raw TinyStories text file exists in `data_dir` and return `(path, source)`."""
    data_dir.mkdir(parents=True, exist_ok=True)
    raw_path = data_dir / "tinystories_raw.txt"
    meta_path = data_dir / "corpus_source.json"

    if raw_path.exists() and raw_path.stat().st_size >= 1_000_000:
        src = "cached"
        if meta_path.exists():
            src = json.loads(meta_path.read_text(encoding="utf-8")).get("source", "cached")
        return raw_path, src

    source = "local_synthetic_fallback"
    if allow_download:
        try:
            req = urllib.request.Request(
                TINYSTORIES_VALID_URL,
                headers={"User-Agent": "dmoe-benchmark/1.0"},
            )
            with urllib.request.urlopen(req, timeout=20.0) as resp:
                data = resp.read()
            if len(data) >= 1_000_000:
                raw_path.write_bytes(data)
                source = "huggingface:roneneldan/TinyStories:TinyStoriesV2-GPT4-valid.txt"
                meta_path.write_text(
                    json.dumps({"source": source, "bytes": len(data)}, indent=2) + "\n",
                    encoding="utf-8",
                )
                return raw_path, source
        except Exception as exc:
            print(f"[bench.dataset] TinyStories download unavailable ({exc}); using deterministic local fallback", flush=True)

    text = _generate_fallback_tinystories(target_chars=min_chars, seed=2026)
    raw_path.write_text(text, encoding="utf-8")
    meta_path.write_text(
        json.dumps({"source": source, "bytes": raw_path.stat().st_size}, indent=2) + "\n",
        encoding="utf-8",
    )
    return raw_path, source


class FastByteBPE:
    """Compact, deterministic byte-level BPE tokenizer (vocab_size=4096) with word-level caching."""

    def __init__(self, vocab_size: int = 4096, merges: list[tuple[int, int]] | None = None) -> None:
        self.vocab_size = vocab_size
        self.merges: list[tuple[int, int]] = merges or []
        self._merge_ranks: dict[tuple[int, int], int] = {
            pair: idx for idx, pair in enumerate(self.merges)
        }
        self._word_cache: dict[str, list[int]] = {}

    @classmethod
    def train(cls, text: str, vocab_size: int = 4096, max_train_chars: int = 1_500_000) -> FastByteBPE:
        """Deterministically train byte-level BPE merges on `text[:max_train_chars]`."""
        sample = text[:max_train_chars]
        word_counts: collections.Counter[str] = collections.Counter(WORD_RE.findall(sample))
        # Keep top 12,000 most frequent word pieces for fast, deterministic BPE training.
        vocab_words: list[list[int]] = []
        freqs: list[int] = []
        for word, count in sorted(word_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:12_000]:
            b = word.encode("utf-8")
            if b:
                vocab_words.append(list(b))
                freqs.append(count)

        num_merges = max(0, vocab_size - (EOT_TOKEN_ID + 1))
        merges: list[tuple[int, int]] = []
        next_id = EOT_TOKEN_ID + 1

        # Build initial pair counts & inverted index for fast incremental BPE updates.
        pair_counts: dict[tuple[int, int], int] = collections.defaultdict(int)
        pair_words: dict[tuple[int, int], set[int]] = collections.defaultdict(set)
        for w_idx, syms in enumerate(vocab_words):
            f = freqs[w_idx]
            for i in range(len(syms) - 1):
                p = (syms[i], syms[i + 1])
                pair_counts[p] += f
                pair_words[p].add(w_idx)

        for _ in range(num_merges):
            if not pair_counts:
                break
            best_pair, best_cnt = max(pair_counts.items(), key=lambda kv: (kv[1], -kv[0][0], -kv[0][1]))
            if best_cnt < 2:
                break
            merges.append(best_pair)
            affected = list(pair_words.pop(best_pair, ()))
            pair_counts.pop(best_pair, None)

            a, b = best_pair
            for w_idx in affected:
                syms = vocab_words[w_idx]
                f = freqs[w_idx]
                # Remove old pair contributions for this word
                for i in range(len(syms) - 1):
                    p = (syms[i], syms[i + 1])
                    if p in pair_counts:
                        pair_counts[p] -= f
                        if pair_counts[p] <= 0:
                            pair_counts.pop(p, None)
                    if p in pair_words:
                        pair_words[p].discard(w_idx)
                # Merge all occurrences of (a, b) -> next_id
                new_syms: list[int] = []
                i = 0
                n = len(syms)
                while i < n:
                    if i + 1 < n and syms[i] == a and syms[i + 1] == b:
                        new_syms.append(next_id)
                        i += 2
                    else:
                        new_syms.append(syms[i])
                        i += 1
                vocab_words[w_idx] = new_syms
                # Add updated pair contributions
                for i in range(len(new_syms) - 1):
                    p = (new_syms[i], new_syms[i + 1])
                    pair_counts[p] += f
                    pair_words[p].add(w_idx)
            next_id += 1

        return cls(vocab_size=vocab_size, merges=merges)

    def save(self, path: pathlib.Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps({"vocab_size": self.vocab_size, "merges": self.merges}),
            encoding="utf-8",
        )

    @classmethod
    def load(cls, path: pathlib.Path) -> FastByteBPE:
        data = json.loads(path.read_text(encoding="utf-8"))
        merges = [(int(a), int(b)) for a, b in data["merges"]]
        return cls(vocab_size=int(data["vocab_size"]), merges=merges)

    def _encode_word(self, word: str) -> list[int]:
        cached = self._word_cache.get(word)
        if cached is not None:
            return cached
        syms = list(word.encode("utf-8"))
        if len(syms) >= 2:
            ranks = self._merge_ranks
            while len(syms) >= 2:
                best_rank = None
                best_pair = None
                for i in range(len(syms) - 1):
                    p = (syms[i], syms[i + 1])
                    r = ranks.get(p)
                    if r is not None and (best_rank is None or r < best_rank):
                        best_rank = r
                        best_pair = p
                if best_pair is None or best_rank is None:
                    break
                new_id = EOT_TOKEN_ID + 1 + best_rank
                a, b = best_pair
                merged: list[int] = []
                i = 0
                n = len(syms)
                while i < n:
                    if i + 1 < n and syms[i] == a and syms[i + 1] == b:
                        merged.append(new_id)
                        i += 2
                    else:
                        merged.append(syms[i])
                        i += 1
                syms = merged
        self._word_cache[word] = syms
        return syms

    def encode(self, text: str) -> list[int]:
        out: list[int] = []
        for segment in text.split("<|endoftext|>"):
            if segment:
                for word in WORD_RE.findall(segment):
                    out.extend(self._encode_word(word))
            out.append(EOT_TOKEN_ID)
        return out


class MicroShardDataset:
    """Memory-mapped `uint16` token dataset providing deterministic `DyLUWorker` batch loaders."""

    def __init__(
        self,
        train_path: pathlib.Path,
        val_path: pathlib.Path,
        vocab_size: int,
        source: str,
        dataset_sha256: str,
    ) -> None:
        self.train_path = train_path
        self.val_path = val_path
        self.vocab_size = vocab_size
        self.source = source
        self.dataset_sha256 = dataset_sha256
        self.train_tokens = np.memmap(train_path, dtype=np.uint16, mode="r")
        self.val_tokens = np.memmap(val_path, dtype=np.uint16, mode="r")

    def make_batch_loader(self, batch_size: int, seq_len: int):
        """Return a deterministic `(dataset_offset, token_count) -> (x, y)` batch loader."""
        arr = self.train_tokens
        n_total = int(arr.shape[0])
        span = batch_size * (seq_len + 1)
        if n_total <= span + 1:
            raise ValueError(f"train token shard too small ({n_total}) for batch_size={batch_size}, seq_len={seq_len}")
        max_start = n_total - span - 1

        def load(dataset_offset: int, _token_count: int) -> tuple[torch.Tensor, torch.Tensor]:
            # Map arbitrary monotonically increasing dataset_offset cleanly into [0, max_start].
            start = int(dataset_offset) % max_start
            chunk = np.asarray(arr[start : start + span], dtype=np.int64).reshape(batch_size, seq_len + 1)
            x = torch.from_numpy(chunk[:, :-1].copy())
            y = torch.from_numpy(chunk[:, 1:].copy())
            return x, y

        return load

    def get_val_batches(
        self, num_batches: int, batch_size: int, seq_len: int
    ) -> list[tuple[torch.Tensor, torch.Tensor]]:
        arr = self.val_tokens
        n_total = int(arr.shape[0])
        span = batch_size * (seq_len + 1)
        max_start = max(1, n_total - span - 1)
        batches: list[tuple[torch.Tensor, torch.Tensor]] = []
        for i in range(num_batches):
            start = (i * span) % max_start
            chunk = np.asarray(arr[start : start + span], dtype=np.int64).reshape(batch_size, seq_len + 1)
            batches.append((torch.from_numpy(chunk[:, :-1].copy()), torch.from_numpy(chunk[:, 1:].copy())))
        return batches


def build_or_load_tinystories_shards(
    data_dir: pathlib.Path,
    vocab_size: int = 4096,
    target_tokens: int = 5_000_000,
    val_fraction: float = 0.05,
    allow_download: bool = True,
) -> MicroShardDataset:
    """Build or load cached deterministic BPE `uint16` TinyStories micro-shards."""
    data_dir.mkdir(parents=True, exist_ok=True)
    train_bin = data_dir / f"train_v{vocab_size}_{target_tokens}.bin"
    val_bin = data_dir / f"val_v{vocab_size}_{target_tokens}.bin"
    manifest_path = data_dir / f"manifest_v{vocab_size}_{target_tokens}.json"

    if train_bin.exists() and val_bin.exists() and manifest_path.exists():
        meta = json.loads(manifest_path.read_text(encoding="utf-8"))
        return MicroShardDataset(
            train_path=train_bin,
            val_path=val_bin,
            vocab_size=int(meta["vocab_size"]),
            source=str(meta["source"]),
            dataset_sha256=str(meta["sha256"]),
        )

    t0 = time.monotonic()
    raw_path, source = ensure_raw_corpus(
        data_dir, min_chars=max(24_000_000, target_tokens * 5), allow_download=allow_download
    )
    raw_text = raw_path.read_text(encoding="utf-8", errors="ignore")

    tok_path = data_dir / f"bpe_{vocab_size}.json"
    if tok_path.exists():
        tokenizer = FastByteBPE.load(tok_path)
    else:
        print(f"[bench.dataset] Training deterministic BPE-{vocab_size} tokenizer on {raw_path.name}...", flush=True)
        tokenizer = FastByteBPE.train(raw_text, vocab_size=vocab_size)
        tokenizer.save(tok_path)

    print(f"[bench.dataset] Tokenizing TinyStories corpus to {target_tokens:,} tokens...", flush=True)
    tokens: list[int] = []
    # Tokenize in deterministic chunks until we reach `target_tokens` (looping corpus if shorter).
    chunk_chars = 2_000_000
    pos = 0
    while len(tokens) < target_tokens:
        end = min(len(raw_text), pos + chunk_chars)
        seg = raw_text[pos:end]
        if not seg:
            pos = 0
            continue
        tokens.extend(tokenizer.encode(seg))
        pos = end if end < len(raw_text) else 0

    arr = np.asarray(tokens[:target_tokens], dtype=np.uint16)
    val_count = max(65_536, int(target_tokens * val_fraction))
    train_arr = arr[:-val_count]
    val_arr = arr[-val_count:]

    train_arr.tofile(train_bin)
    val_arr.tofile(val_bin)
    digest = hashlib.sha256(train_arr[:65536].tobytes() + val_arr[:65536].tobytes()).hexdigest()
    meta = {
        "source": source,
        "vocab_size": vocab_size,
        "target_tokens": target_tokens,
        "train_tokens": int(train_arr.shape[0]),
        "val_tokens": int(val_arr.shape[0]),
        "sha256": digest,
        "build_sec": round(time.monotonic() - t0, 2),
    }
    manifest_path.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"[bench.dataset] Built shards: train={meta['train_tokens']:,} val={meta['val_tokens']:,} "
        f"vocab={vocab_size} source={source} in {meta['build_sec']}s",
        flush=True,
    )
    return MicroShardDataset(
        train_path=train_bin,
        val_path=val_bin,
        vocab_size=vocab_size,
        source=source,
        dataset_sha256=digest,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Build deterministic TinyStories BPE micro-shards")
    parser.add_argument("--data-dir", default="bench/data")
    parser.add_argument("--vocab-size", type=int, default=4096)
    parser.add_argument("--target-tokens", type=int, default=5_000_000)
    parser.add_argument("--no-download", action="store_true")
    args = parser.parse_args()
    build_or_load_tinystories_shards(
        data_dir=pathlib.Path(args.data_dir),
        vocab_size=args.vocab_size,
        target_tokens=args.target_tokens,
        allow_download=not args.no_download,
    )


if __name__ == "__main__":
    main()
