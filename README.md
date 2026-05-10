# TILLU OSINT TOOL

A comprehensive **Open Source Intelligence (OSINT)** tool for Linux systems that performs advanced reconnaissance, system monitoring, IP geolocation, and data gathering with user consent.

## ✨ Features

- **OSINT Searches**: Perform reconnaissance on targets using multiple data sources
- **System Monitor**: Real-time monitoring of system resources and activities
- **IP Geolocation**: Geolocate IP addresses and gather network intelligence
- **Phone Validation**: Validate and analyze phone numbers
- **Remote Consent**: Built-in consent mechanisms for ethical data gathering
- **Asynchronous Requests**: Fast parallel data gathering using async/await
- **Database Support**: SQLite integration for data persistence
- **Comprehensive Logging**: Detailed logging of all operations
- **Styled Output**: Beautiful colored terminal output

## 📋 Requirements

- **Python 3.8+**
- **Linux OS** (recommended)
- Internet connection for OSINT operations

## 🚀 Installation

### 1. Clone the Repository

```bash
git clone https://github.com/yourusername/TILLU_OSINT_TOOL.git
cd TILLU_OSINT_TOOL
```

### 2. Create Virtual Environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure Environment (Optional)

Create a `.env` file for API keys and configuration:

```bash
cp .env.example .env
# Edit .env with your configuration
```

## 📖 Usage

### Run the Tool

```bash
python3 Tillu_Osint.py
```

### Basic Operations

```python
# Import the tool
from Tillu_Osint import OSINTTool

# Create instance
tool = OSINTTool()

# Run operations
tool.search(target)
tool.monitor_system()
tool.geolocate_ip(ip_address)
```

## 🔧 Configuration

The tool uses environment variables from `.env`:

```
# API Keys
SEARCH_API_KEY=your_key_here

# Logging
LOG_LEVEL=INFO

# Database
DB_PATH=./data/osint.db
```

## 📁 Project Structure

```
TILLU_OSINT_TOOL/
├── Tillu_Osint.py          # Main tool
├── requirements.txt         # Dependencies
├── README.md               # This file
├── .gitignore             # Git ignore rules
├── .env.example           # Example environment file
├── logs/                  # Log files
├── data/                  # Data storage
├── projects/              # Project files
└── system_data/           # System monitoring data
```

## ⚖️ Ethical Use & Legal Notice

**Important**: This tool is designed for **authorized security research and legitimate OSINT purposes only**.

- Only use this tool on systems/networks you own or have explicit permission to test
- Comply with all applicable laws and regulations in your jurisdiction
- Respect privacy and data protection regulations (GDPR, CCPA, etc.)
- Unauthorized access to computer systems is illegal

**The developers are not responsible for misuse of this tool.**

## 🔐 Security

- All sensitive data (API keys, personal information) should be kept in `.env` file
- Never commit sensitive data to version control
- Use `.gitignore` to exclude sensitive files
- Review logs for any unauthorized access attempts

## 🐛 Troubleshooting

### ModuleNotFoundError

Ensure all dependencies are installed:
```bash
pip install -r requirements.txt
```

### Permission Denied

Run with appropriate permissions:
```bash
chmod +x Tillu_Osint.py
python3 Tillu_Osint.py
```

### Network Issues

Check your internet connection and firewall settings. Some OSINT sources may require API keys.

## 📝 Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## 📄 License

This project is licensed under the MIT License - see LICENSE file for details.

## 👨‍💻 Author

**TILLU** - Open Source Intelligence Tool Developer

## 🤝 Support

- Create an issue for bugs and feature requests
- Check existing issues before creating new ones
- Provide detailed information when reporting bugs

## ⭐ Show Your Support

If you find this tool useful, please give it a star! ⭐

## 📮 Contact

For questions or suggestions, feel free to open an issue on GitHub.

---

**Happy OSINT! 🔍**
