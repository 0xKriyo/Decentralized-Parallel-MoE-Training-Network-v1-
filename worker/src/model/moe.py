"""Fine-grained Mixture-of-Experts (MoE) Transformer with shared attention/router
backbone and modular SwiGLU experts. Cleanly supports layer-range execution for
Tier 2 pipelining (Phase 5) and scales from tiny CI configs to billion-parameter models.
"""

from __future__ import annotations

from dataclasses import dataclass

import torch
import torch.nn as nn
import torch.nn.functional as F


@dataclass(frozen=True)
class MoEConfig:
    vocab_size: int = 256
    d_model: int = 128
    n_heads: int = 4
    n_layers: int = 4
    num_experts: int = 8
    top_k: int = 2
    expert_hidden_dim: int = 128
    max_seq_len: int = 64
    aux_loss_coef: float = 0.01
    rms_norm_eps: float = 1e-6

    @classmethod
    def tiny_ci(cls) -> MoEConfig:
        """Compact ~1.2M-param MoE config for fast CPU/single-GPU integration tests."""
        return cls(
            vocab_size=256,
            d_model=128,
            n_heads=4,
            n_layers=4,
            num_experts=8,
            top_k=2,
            expert_hidden_dim=128,
            max_seq_len=64,
        )

    @classmethod
    def small_15m(cls) -> MoEConfig:
        """~15M-param workstation MoE config matching PLAN.md Phase 4 target."""
        return cls(
            vocab_size=4096,
            d_model=256,
            n_heads=8,
            n_layers=8,
            num_experts=16,
            top_k=2,
            expert_hidden_dim=256,
            max_seq_len=256,
        )


class RMSNorm(nn.Module):
    def __init__(self, dim: int, eps: float = 1e-6) -> None:
        super().__init__()
        self.eps = eps
        self.weight = nn.Parameter(torch.ones(dim))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        norm = x.float().pow(2).mean(dim=-1, keepdim=True).add(self.eps).rsqrt()
        return (x.float() * norm).to(x.dtype) * self.weight


class CausalSelfAttention(nn.Module):
    def __init__(self, d_model: int, n_heads: int) -> None:
        super().__init__()
        if d_model % n_heads != 0:
            raise ValueError(f"d_model ({d_model}) must be divisible by n_heads ({n_heads})")
        self.n_heads = n_heads
        self.head_dim = d_model // n_heads
        self.qkv = nn.Linear(d_model, 3 * d_model, bias=False)
        self.proj = nn.Linear(d_model, d_model, bias=False)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        bsz, seq_len, dim = x.shape
        qkv = self.qkv(x).view(bsz, seq_len, 3, self.n_heads, self.head_dim)
        q, k, v = qkv.unbind(dim=2)
        q = q.transpose(1, 2)
        k = k.transpose(1, 2)
        v = v.transpose(1, 2)
        out = F.scaled_dot_product_attention(q, k, v, is_causal=True)
        out = out.transpose(1, 2).contiguous().view(bsz, seq_len, dim)
        return self.proj(out)


class ExpertFFN(nn.Module):
    """Modular fine-grained SwiGLU feed-forward expert."""

    def __init__(self, d_model: int, hidden_dim: int) -> None:
        super().__init__()
        self.w1 = nn.Linear(d_model, hidden_dim, bias=False)
        self.w2 = nn.Linear(hidden_dim, d_model, bias=False)
        self.w3 = nn.Linear(d_model, hidden_dim, bias=False)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.w2(F.silu(self.w1(x)) * self.w3(x))


class TopKRouter(nn.Module):
    """Token-choice Top-k MoE router with Switch-style load balancing auxiliary loss."""

    def __init__(self, d_model: int, num_experts: int, top_k: int) -> None:
        super().__init__()
        self.num_experts = num_experts
        self.top_k = min(top_k, num_experts)
        self.gate = nn.Linear(d_model, num_experts, bias=False)

    def forward(
        self, x: torch.Tensor
    ) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        # x: [tokens, d_model]
        logits = self.gate(x).float()
        probs = F.softmax(logits, dim=-1)
        topk_probs, topk_indices = torch.topk(probs, k=self.top_k, dim=-1)
        topk_weights = topk_probs / topk_probs.sum(dim=-1, keepdim=True).clamp_min(1e-9)

        # Load-balancing auxiliary loss: E * sum_e(f_e * P_e)
        one_hot = F.one_hot(topk_indices, num_classes=self.num_experts).float()
        tokens_per_expert = one_hot.sum(dim=1).mean(dim=0) / self.top_k
        router_prob_per_expert = probs.mean(dim=0)
        aux_loss = self.num_experts * (tokens_per_expert * router_prob_per_expert).sum()
        return topk_weights.to(x.dtype), topk_indices, aux_loss


class FineGrainedMoELayer(nn.Module):
    """Single Transformer block with shared attention + router + E modular experts."""

    def __init__(self, cfg: MoEConfig) -> None:
        super().__init__()
        self.attn_norm = RMSNorm(cfg.d_model, eps=cfg.rms_norm_eps)
        self.attn = CausalSelfAttention(cfg.d_model, cfg.n_heads)
        self.ffn_norm = RMSNorm(cfg.d_model, eps=cfg.rms_norm_eps)
        self.router = TopKRouter(cfg.d_model, cfg.num_experts, cfg.top_k)
        self.experts = nn.ModuleList(
            [ExpertFFN(cfg.d_model, cfg.expert_hidden_dim) for _ in range(cfg.num_experts)]
        )

    def forward(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        x = x + self.attn(self.attn_norm(x))
        h = self.ffn_norm(x)
        orig_shape = h.shape
        flat_h = h.view(-1, orig_shape[-1])

        weights, indices, aux_loss = self.router(flat_h)
        combined = torch.zeros_like(flat_h)

        for expert_idx, expert in enumerate(self.experts):
            mask = indices == expert_idx
            if not mask.any():
                continue
            tok_pos, slot_pos = torch.where(mask)
            expert_in = flat_h[tok_pos]
            expert_out = expert(expert_in)
            w = weights[tok_pos, slot_pos].unsqueeze(-1)
            combined.index_add_(0, tok_pos, expert_out * w)

        x = x + combined.view(orig_shape)
        return x, aux_loss


class FineGrainedMoEModel(nn.Module):
    """Configurable causal language model with shared backbone and fine-grained MoE layers."""

    def __init__(self, cfg: MoEConfig) -> None:
        super().__init__()
        self.cfg = cfg
        self.tok_emb = nn.Embedding(cfg.vocab_size, cfg.d_model)
        self.pos_emb = nn.Embedding(cfg.max_seq_len, cfg.d_model)
        self.layers = nn.ModuleList([FineGrainedMoELayer(cfg) for _ in range(cfg.n_layers)])
        self.final_norm = RMSNorm(cfg.d_model, eps=cfg.rms_norm_eps)
        self.lm_head = nn.Linear(cfg.d_model, cfg.vocab_size, bias=False)
        self._init_weights()

    def _init_weights(self) -> None:
        for module in self.modules():
            if isinstance(module, nn.Linear):
                nn.init.normal_(module.weight, mean=0.0, std=0.02)
            elif isinstance(module, nn.Embedding):
                nn.init.normal_(module.weight, mean=0.0, std=0.02)

    def embed(self, input_ids: torch.Tensor) -> torch.Tensor:
        _, seq_len = input_ids.shape
        if seq_len > self.cfg.max_seq_len:
            raise ValueError(f"seq_len {seq_len} exceeds max_seq_len {self.cfg.max_seq_len}")
        positions = torch.arange(seq_len, device=input_ids.device).unsqueeze(0)
        return self.tok_emb(input_ids) + self.pos_emb(positions)

    def forward_layers(
        self,
        hidden: torch.Tensor,
        start_layer: int,
        end_layer: int,
    ) -> tuple[torch.Tensor, torch.Tensor]:
        """Run a contiguous slice of layers [start_layer, end_layer) for Tier 2 pipelining."""
        total_aux = hidden.new_zeros((), dtype=torch.float32)
        for idx in range(start_layer, end_layer):
            hidden, aux = self.layers[idx](hidden)
            total_aux = total_aux + aux
        return hidden, total_aux

    def project_head(self, hidden: torch.Tensor) -> torch.Tensor:
        return self.lm_head(self.final_norm(hidden))

    def forward(
        self,
        input_ids: torch.Tensor,
        targets: torch.Tensor | None = None,
    ) -> tuple[torch.Tensor, torch.Tensor | None, torch.Tensor]:
        hidden = self.embed(input_ids)
        hidden, total_aux = self.forward_layers(hidden, 0, len(self.layers))
        logits = self.project_head(hidden)
        aux_loss = total_aux / max(1, len(self.layers))

        loss: torch.Tensor | None = None
        if targets is not None:
            ce_loss = F.cross_entropy(
                logits.float().reshape(-1, logits.size(-1)),
                targets.reshape(-1),
            )
            loss = ce_loss + self.cfg.aux_loss_coef * aux_loss
        return logits, loss, aux_loss

    def num_parameters(self) -> int:
        return sum(p.numel() for p in self.parameters())
