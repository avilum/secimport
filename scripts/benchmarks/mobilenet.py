"""CPU forward passes, batch size one. Load pretrained weights before timing."""
import hashlib
import os
import time

import torch
from torchvision.models import MobileNet_V2_Weights, mobilenet_v2

torch.set_num_threads(1)
torch.manual_seed(42)
model = mobilenet_v2(weights=MobileNet_V2_Weights.IMAGENET1K_V2).eval()
image = torch.randn(1, 3, 224, 224)
with torch.inference_mode():
    for _ in range(5):
        reference = model(image)
    start = time.perf_counter_ns()
    for _ in range(30):
        output = model(image)
    elapsed = time.perf_counter_ns() - start
if output.shape != (1, 1000) or not torch.equal(output, reference) or not output.isfinite().all():
    raise ValueError("Invalid logits")
digest = hashlib.sha256(output.numpy().tobytes()).hexdigest()
os.write(1, f"{digest} {elapsed}\n".encode())
