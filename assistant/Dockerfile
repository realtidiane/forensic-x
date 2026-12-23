# Ollama 0.40.25, sans les bibliothèques pour cartes graphiques : 4,3 Go de moins.
FROM ollama/ollama@sha256:d77166071334b4e4f1047054cbf9492e444b2d34dcd4b4dea571ef3aeeed896d AS source

FROM ubuntu:26.04
COPY --from=source /usr/bin/ollama /usr/bin/ollama
COPY --from=source /usr/lib/ollama/lib*.so* /usr/lib/ollama/llama-* /usr/lib/ollama/
ENV HOME=/tmp OLLAMA_MODELS=/modeles OLLAMA_NOPRUNE=1
USER 65534:65534
EXPOSE 11434
CMD ["ollama", "serve"]
