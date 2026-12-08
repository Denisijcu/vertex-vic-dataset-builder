import os
import glob
import shutil

# 1. Fijar 1 sola GPU y desactivar W&B ANTES de importar PyTorch/Unsloth
os.environ["CUDA_VISIBLE_DEVICES"] = "0"
os.environ["WANDB_DISABLED"] = "true"
os.environ["HF_HUB_ENABLE_HF_TRANSFER"] = "1"

# 2. Instalar Unsloth con binarios precompilados (sin compilar xformers)
!pip install -q --prefer-binary --no-cache-dir unsloth hf_transfer

# 3. Imports SIEMPRE después de instalar y fijar CUDA_VISIBLE_DEVICES
import torch
from kaggle_secrets import UserSecretsClient
from huggingface_hub import HfApi
from unsloth import FastLanguageModel, is_bfloat16_supported
from unsloth.chat_templates import get_chat_template, train_on_responses_only
from datasets import load_dataset
from trl import SFTTrainer, SFTConfig

# 4. Pre-flight de GPU, Hugging Face (privado) y dataset v2
assert torch.cuda.is_available(), "❌ No hay GPU activa. Activa GPU T4 x2 en Session options."

HF_REPO_ID = "Denisijcu/vic-gemma-2b-v2-gguf"
HF_TOKEN = UserSecretsClient().get_secret("HF_TOKEN")
assert HF_TOKEN and HF_TOKEN.startswith("hf_"), "❌ HF_TOKEN inválido o no adjuntado en Kaggle Add-ons -> Secrets."

# Hardening OWASP LLM02: validar permiso Write y pre-crear repo PRIVADO antes de entrenar
hf_api = HfApi(token=HF_TOKEN)
hf_user = hf_api.whoami()["name"]
hf_api.create_repo(
    repo_id=HF_REPO_ID,
    repo_type="model",
    private=True,
    exist_ok=True,
)
print(f"✅ Hugging Face OK ({hf_user}) | Repo privado listo: {HF_REPO_ID}")

matches = glob.glob("/kaggle/input/**/vic_gemma_sft_v2_clean.jsonl", recursive=True)
if not matches:
    matches = glob.glob("/kaggle/input/**/vic_gemma_sft*.jsonl", recursive=True)
assert len(matches) > 0, "❌ No se encontró vic_gemma_sft_v2_clean.jsonl en /kaggle/input."

DATASET_PATH = matches[0]
MAX_SEQ_LENGTH = 2048  # Evita OOM en T4 (16 GB VRAM) y mantiene buena velocidad

print(f"✅ GPU activa: {torch.cuda.get_device_name(0)}")
print(f"✅ Dataset localizado en: {DATASET_PATH}")

# 5. Cargar modelo base Gemma 2 (2B) en 4-bit + adaptadores LoRA
model, tokenizer = FastLanguageModel.from_pretrained(
    model_name="unsloth/gemma-2-2b-it-bnb-4bit",
    max_seq_length=MAX_SEQ_LENGTH,
    dtype=None,
    load_in_4bit=True,
)

model = FastLanguageModel.get_peft_model(
    model,
    r=16,
    target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
    lora_alpha=32,
    lora_dropout=0,
    bias="none",
    use_gradient_checkpointing="unsloth",
    random_state=42,
)

# 6. Aplicar plantilla nativa de Gemma y cargar dataset desde DATASET_PATH
tokenizer = get_chat_template(tokenizer, chat_template="gemma")
dataset = load_dataset("json", data_files=DATASET_PATH, split="train")

def format_prompts(examples):
    texts = [
        tokenizer.apply_chat_template(convo, tokenize=False, add_generation_prompt=False)
        for convo in examples["conversations"]
    ]
    return {"text": texts}

dataset = dataset.map(format_prompts, batched=True)

# 7. Configurar entrenamiento con máscara solo sobre respuestas del asistente
trainer = SFTTrainer(
    model=model,
    tokenizer=tokenizer,
    train_dataset=dataset,
    dataset_text_field="text",
    max_seq_length=MAX_SEQ_LENGTH,
    packing=False,
    args=SFTConfig(
        per_device_train_batch_size=2,
        gradient_accumulation_steps=4,
        warmup_steps=30,
        num_train_epochs=1,
        learning_rate=2e-4,
        fp16=not is_bfloat16_supported(),
        bf16=is_bfloat16_supported(),
        logging_steps=25,
        optim="adamw_8bit",
        weight_decay=0.01,
        lr_scheduler_type="cosine",
        seed=42,
        output_dir="outputs",
        report_to="none",
        save_strategy="steps",
        save_steps=300,
        save_total_limit=1,
    ),
)

trainer = train_on_responses_only(
    trainer,
    instruction_part="<start_of_turn>user\n",
    response_part="<start_of_turn>model\n",
)

# 8. Validación Pre-Flight (evita entrenar con loss = 0.0 / NaN)
sample_txt = dataset[0]["text"]
assert "<start_of_turn>user\n" in sample_txt and "<start_of_turn>model\n" in sample_txt, "❌ Error en plantilla Gemma."
active_tokens = sum(1 for x in trainer.train_dataset[0]["labels"] if x != -100)
assert active_tokens > 0, "❌ Error: train_on_responses_only enmascaró todos los tokens."
print(f"✅ Pre-flight OK | Registros: {len(dataset)} | Tokens activos muestra 0: {active_tokens}")

# 9. Entrenar
trainer_stats = trainer.train()
print("✅ Entrenamiento finalizado:", trainer_stats)

# 10. Limpiar checkpoints temporales para liberar disco antes de cuantizar y subir
shutil.rmtree("outputs", ignore_errors=True)

# 11. Exportación y subida directa a Hugging Face (GGUF Q4_K_M)
model.push_to_hub_gguf(
    HF_REPO_ID,
    tokenizer,
    quantization_method="q4_k_m",
    token=HF_TOKEN,
)
print(f"✅ GGUF Q4_K_M subido en privado: https://huggingface.co/{HF_REPO_ID}")