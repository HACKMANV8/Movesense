# Movesense
# 🛡️ PhishDet – AI-Powered Phishing & Scam Detection Assistant

> **“Security is not a product, but a process.” – Bruce Schneier**

PhishDet is an **AI-driven phishing and scam detection assistant** built to **protect everyday internet users** from malicious links, fraudulent emails, and suspicious messages.  
It integrates real-time scanning, email heuristics, and live threat intelligence visualization — all in a sleek, web-based dashboard.

![Banner](https://user-images.githubusercontent.com/yourusername/banner-placeholder.png) <!-- Replace with your banner image -->

---

## 🚀 Table of Contents
- [✨ Overview](#-overview)
- [🧠 Features](#-features)
- [🎯 Problem Statement](#-problem-statement)
- [🔍 How It Works](#-how-it-works)
- [🧩 Tech Stack](#-tech-stack)
- [⚙️ Installation & Setup](#️-installation--setup)
- [🌐 API Endpoints](#-api-endpoints)
- [📊 Live Threat Map](#-live-threat-map)
- [📬 Future Scope](#-future-scope)
- [🤝 Team & Credits](#-team--credits)
- [📜 License](#-license)

---

## ✨ Overview

Phishing attacks are the **#1 vector** for identity theft, ransomware, and financial scams.  
Most users cannot differentiate between **legitimate and fake communication**.  
PhishDet aims to bridge that gap by providing an **AI-powered, easy-to-use** tool for **real-time scam detection and awareness**.

It’s a **full-stack solution** combining:
- 🚀 **Real-time phishing detection** via ML heuristics.
- 📧 **Email content analysis** for spoofed senders and fraudulent links.
- 💬 **Text message scanning** for scam patterns.
- 🌍 **Live threat intelligence map** powered by MongoDB + Leaflet.
- 🧩 **Modular REST API** backend for integration in any platform.

---

## 🧠 Features

| Category | Feature | Description |
|-----------|----------|-------------|
| 🧩 **Detection** | URL, Email, Text Scanners | Detects phishing patterns, malicious domains, and social engineering keywords |
| 🔍 **Heuristics Engine** | Domain, SPF, DMARC, Link Shorteners, Login Paths | Scores messages using cybersecurity-grade heuristics |
| 📬 **Email Intelligence** | Parses headers, embedded URLs, attachments | Detects spoofed senders, mismatched domains, and fake brands |
| 🌐 **Threat Intelligence Map** | Live global visualization | Shows real-time detected threats with geo-location |
| 💾 **MongoDB Integration** | Persistent incident logging | Stores analysis, verdicts, and threat coordinates |
| 🧠 **AI Explainability** | Confidence & indicator breakdown | Helps users understand *why* a message was flagged |
| 🛡️ **Offline-Ready Frontend** | Pure JS, no heavy frameworks | Runs seamlessly on Live Server or localhost |

---

## 🎯 Problem Statement

> _“How can we protect non-technical users from falling for phishing scams, fake websites, and malicious messages?”_

PhishDet answers this with a **universal security assistant** that:
- Detects scams across multiple input types (URL, Email, Text).
- Visualizes real-time phishing activity.
- Provides simple, human-readable insights instead of raw data.

---

## 🔍 How It Works

### 🧩 1. URL Scanner
- Extracts domain, protocol, path, and keywords.
- Flags malicious structures: IP-based URLs, long paths, suspicious subdomains.
- Integrates VirusTotal-style heuristics for confidence scoring.

### 📧 2. Email Analyzer
- Parses sender, SPF, DMARC, subject, and body.
- Detects spoofed “from” addresses, suspicious attachments, embedded phishing links.
- Uses weighted scoring to determine *safe*, *suspicious*, or *phishing* verdicts.

### 💬 3. Text Scanner
- Identifies social-engineering keywords like “URGENT”, “verify”, “limited time”.
- Extracts embedded URLs and cross-checks with phishing heuristics.

### 🌍 4. Threat Intelligence Map
- Plots phishing detections across the globe.
- Real-time MongoDB feed visualized via Leaflet.js.
- Updates dynamically as new incidents are detected.

### 🧠 5. AI Verdict Engine
Each input (URL, email, text) is scored based on:
- Keyword analysis  
- Domain reputation  
- DNS / SPF / DMARC checks  
- Embedded URL classification  
- Network & Geo heuristics  

Final verdict:
> **Phishing** (≥80) | **Suspicious** (50–79) | **Safe** (<50)

---

## 🧩 Tech Stack

| Layer | Technology |
|--------|-------------|
| **Frontend** | HTML5, TailwindCSS, Vanilla JS, Leaflet.js |
| **Backend** | Node.js, Express.js, Nodemon |
| **Database** | MongoDB (native driver) |
| **Utilities** | mailparser, dns, node-fetch, dotenv, cors |
| **Visualization** | Leaflet, OpenStreetMap |
| **Deployment-ready** | Vercel (Frontend) + Render/Heroku (Backend) |

---

## ⚙️ Installation & Setup

### 🔧 Prerequisites
- Node.js ≥ 18  
- MongoDB installed and running locally  
- Git  
- VS Code with Live Server extension (for frontend)

### 🧩 Steps
```bash
# 1. Clone repo
git clone https://github.com/<yourusername>/PhishDet.git
cd PhishDet

# 2. Install backend dependencies
cd phishdet-backend
npm install

# 3. Create .env file
MONGO_URI=mongodb://127.0.0.1:27017
MONGO_DB=phishdet
PORT=5000

# 4. Start backend
npm run dev

# 5. Run frontend
# Open index.html with Live Server (VS Code)

# Access frontend:
# http://127.0.0.1:5500 (Live Server)
# Backend API: http://localhost:5000
