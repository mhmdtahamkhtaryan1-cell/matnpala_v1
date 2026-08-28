# matnpala_v1
# MatnPala - Persian Text Summarization Engine

MatnPala is a lightweight, high-performance text summarization engine designed specifically for Persian language. It extracts the most important sentences from any Persian text using a multi‑factor scoring system and provides a concise, readable summary.

The project is developed as a single PHP file and can be deployed instantly on any PHP 8.0+ server. No external libraries or services are required.

---

## Features

- 10‑factor sentence scoring: keyword relevance, position, signal words, title similarity, named entities, discourse markers, paragraph coverage, sentence length, lexical diversity, and semantic vectors
- 1500+ Persian stop words for noise reduction
- 500+ Persian signal words for detecting key sentences
- Automatic language detection (Persian, English, or mixed)
- REST API with GET and POST support, JSON response
- Security: rate limiting, IP blocking, SQL injection protection, XSS protection, input sanitization
- Pure PHP 8.0+, single file, no dependencies

---

## Quick Start

1. Upload `index.php` to your PHP server (PHP 8.0+ required).
2. Send a request via GET

---

## API Usage

### GET Request
