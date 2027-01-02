FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 TORCH_HOME=/opt/torch
RUN pip install --no-cache-dir torch==2.8.0 torchvision==0.23.0 fastapi==0.116.1 httpx==0.28.1
RUN python -c 'from torchvision.models import MobileNet_V2_Weights as W; W.IMAGENET1K_V2.get_state_dict(progress=False, check_hash=True)'
