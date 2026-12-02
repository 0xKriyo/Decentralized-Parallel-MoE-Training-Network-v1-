"""Host-RAM ZeRO-Offload AdamW optimizer with an isolated staged commit buffer.

In Tier 2 ZeRO-Offload mode:
- FP32 master weights and AdamW momentum states (exp_avg, exp_avg_sq) live in
  pinned CPU host RAM (when CUDA is available, or standard CPU RAM in CPU-only CI).
- Micro-batch gradients are accumulated into a separate staging buffer WITHOUT
  mutating AdamW states or master weights.
- Only after receiving a coordinator-signed CommitAck (`COMMIT_STATUS_ACCEPTED`)
  does `commit_staged_step()` step AdamW and copy updated weights back to the device.
- On `COMMIT_STATUS_REJECT_STALE`, `discard_staged()` drops the staging buffer
  cleanly with zero state mutation.
"""

from __future__ import annotations

import math

import torch
import torch.nn as nn


class StagedZeROOffloadAdamW:
    """AdamW optimizer supporting both Tier 1 (in-device) and Tier 2 (host-RAM ZeRO-Offload)
    with mandatory staged gradient commit semantics.
    """

    def __init__(
        self,
        model: nn.Module,
        lr: float = 3e-4,
        betas: tuple[float, float] = (0.9, 0.95),
        eps: float = 1e-8,
        weight_decay: float = 0.01,
        max_grad_norm: float = 1.0,
        offload_to_cpu: bool = True,
        compute_dtype: torch.dtype | None = None,
    ) -> None:
        self.model = model
        self.lr = lr
        self.beta1, self.beta2 = betas
        self.eps = eps
        self.weight_decay = weight_decay
        self.max_grad_norm = max_grad_norm
        self.offload_to_cpu = offload_to_cpu

        first_param = next(model.parameters())
        self.device = first_param.device
        self.compute_dtype = compute_dtype if compute_dtype is not None else first_param.dtype
        self._pin = offload_to_cpu and self.device.type == "cuda"

        self.step_count: int = 0
        self.master_params: dict[str, torch.Tensor] = {}
        self.exp_avg: dict[str, torch.Tensor] = {}
        self.exp_avg_sq: dict[str, torch.Tensor] = {}
        self._staged_grads: dict[str, torch.Tensor] | None = None

        for name, param in model.named_parameters():
            if not param.requires_grad:
                continue
            master = self._alloc_master(param.detach())
            self.master_params[name] = master
            self.exp_avg[name] = torch.zeros_like(master)
            self.exp_avg_sq[name] = torch.zeros_like(master)

    def _alloc_master(self, tensor: torch.Tensor) -> torch.Tensor:
        if self.offload_to_cpu:
            t = tensor.to(device="cpu", dtype=torch.float32).contiguous().clone()
            return t.pin_memory() if self._pin else t
        return tensor.to(device=self.device, dtype=torch.float32).contiguous().clone()

    @property
    def has_staged_gradients(self) -> bool:
        return self._staged_grads is not None

    def load_master_weights(self, state_dict: dict[str, torch.Tensor]) -> None:
        """Replace FP32 master weights from a standardized outer checkpoint and sync to device."""
        with torch.no_grad():
            for name, master in self.master_params.items():
                if name in state_dict:
                    src = state_dict[name].detach().to(device=master.device, dtype=torch.float32)
                    master.copy_(src)
            self._sync_master_to_model()
        self.discard_staged()

    def snapshot_master_weights_cpu(self) -> dict[str, torch.Tensor]:
        """Return detached FP32 CPU clones of all master weights (for θ^(0) and outer delta math)."""
        return {
            name: master.detach().to(device="cpu", dtype=torch.float32).clone()
            for name, master in self.master_params.items()
        }

    def stage_gradients_from_model(self) -> None:
        """Copy current `.grad` tensors into the isolated staging buffer and zero model grads.

        Does NOT modify `master_params`, `exp_avg`, `exp_avg_sq`, or `step_count`.
        """
        staged: dict[str, torch.Tensor] = {}
        target_device = torch.device("cpu") if self.offload_to_cpu else self.device
        with torch.no_grad():
            for name, param in self.model.named_parameters():
                if not param.requires_grad:
                    continue
                if param.grad is None:
                    staged[name] = torch.zeros(
                        param.shape, device=target_device, dtype=torch.float32
                    )
                else:
                    g = param.grad.detach().to(
                        device=target_device,
                        dtype=torch.float32,
                        non_blocking=self._pin,
                    ).clone()
                    staged[name] = g
                param.grad = None
        if self._pin:
            torch.cuda.synchronize(self.device)
        self._staged_grads = staged

    def discard_staged(self) -> None:
        """Immediately discard any staged gradients (called on Coordinator `REJECT_STALE`)."""
        self._staged_grads = None
        self.model.zero_grad(set_to_none=True)

    def commit_staged_step(self) -> int:
        """Apply AdamW using the staged gradient buffer onto FP32 master weights, then sync to device.

        Must ONLY be invoked after coordinator `CommitAck` (`COMMIT_STATUS_ACCEPTED`).
        """
        if self._staged_grads is None:
            raise RuntimeError("commit_staged_step called with empty staging buffer")

        grads = self._staged_grads
        self._staged_grads = None

        with torch.no_grad():
            # Reject NaN/Inf gradients BEFORE mutating step_count, master_params, or AdamW moments.
            total_norm_sq = 0.0
            for name, g in grads.items():
                if not torch.isfinite(g).all():
                    raise ValueError(
                        f"non-finite gradient detected in {name}; refusing to corrupt master weights"
                    )
                total_norm_sq += float(g.pow(2).sum().item())
            if not math.isfinite(total_norm_sq):
                raise ValueError("non-finite global gradient norm; refusing to corrupt master weights")

            # Global L2 gradient clipping across staged FP32 grads.
            if self.max_grad_norm > 0:
                total_norm = math.sqrt(total_norm_sq)
                if total_norm > self.max_grad_norm:
                    scale = self.max_grad_norm / (total_norm + 1e-6)
                    for g in grads.values():
                        g.mul_(scale)

            self.step_count += 1
            bc1 = 1.0 - self.beta1**self.step_count
            bc2 = 1.0 - self.beta2**self.step_count
            step_size = self.lr / bc1
            denom_scale = math.sqrt(bc2)

            for name, master in self.master_params.items():
                g = grads[name]
                m = self.exp_avg[name]
                v = self.exp_avg_sq[name]

                # Decoupled weight decay (AdamW) on 2D+ weight matrices
                if self.weight_decay > 0 and master.ndim >= 2:
                    master.mul_(1.0 - self.lr * self.weight_decay)

                m.mul_(self.beta1).add_(g, alpha=1.0 - self.beta1)
                v.mul_(self.beta2).addcmul_(g, g, value=1.0 - self.beta2)
                denom = (v.sqrt() / denom_scale).add_(self.eps)
                master.addcdiv_(m, denom, value=-step_size)

            self._sync_master_to_model()

        return self.step_count

    def _sync_master_to_model(self) -> None:
        with torch.no_grad():
            for name, param in self.model.named_parameters():
                if name in self.master_params:
                    src = self.master_params[name].to(
                        device=self.device,
                        dtype=self.compute_dtype,
                        non_blocking=self._pin,
                    )
                    param.data.copy_(src)
        if self._pin:
            torch.cuda.synchronize(self.device)
