#!/bin/bash

echo "========================================="
echo "Recon Master - Setup Script"
echo "========================================="
echo ""

# Check Python version
echo "[+] Checking Python version..."
if command -v python3 &> /dev/null; then
    PYTHON_VERSION=$(python3 --version)
    echo "    Found: $PYTHON_VERSION"
else
    echo "    ERROR: Python 3 not found. Please install Python 3.7+"
    exit 1
fi

# Install dependencies
echo ""
echo "[+] Installing Python dependencies..."
pip3 install -r requirements.txt

if [ $? -eq 0 ]; then
    echo "    Dependencies installed successfully!"
else
    echo "    ERROR: Failed to install dependencies"
    exit 1
fi

# Make script executable
echo ""
echo "[+] Making script executable..."
chmod +x recon_master.py
echo "    Done!"

# Create output directory
echo ""
echo "[+] Creating output directory..."
mkdir -p recon_output
echo "    Created: recon_output/"

echo ""
echo "========================================="
echo "Setup Complete! ✓"
echo "========================================="
echo ""
echo "Usage Examples:"
echo "  ./recon_master.py -d example.com"
echo "  python3 recon_master.py -d example.com -o my_results"
echo ""
echo "For more help:"
echo "  ./recon_master.py --help"
echo ""
