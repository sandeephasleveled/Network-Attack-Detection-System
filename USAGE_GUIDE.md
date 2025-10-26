# 🛡️ Network Attack Detection System - Usage Guide

## 🚀 Quick Start

### 1. **Activate Virtual Environment**
```bash
# Windows
.venv\Scripts\activate

# Linux/Mac
source .venv/bin/activate
```

### 2. **Run the Application**
```bash
streamlit run attack.py
```

### 3. **Access the Web Interface**
- Open your browser to: `http://localhost:8501`
- The application will load with a comprehensive dashboard

---

## 📊 System Features

### **Tab 1: Generate Data**
- Create synthetic network telemetry data
- Configure dataset size and attack percentages
- Download generated datasets as CSV

### **Tab 2: Train Model**
- Train RandomForest classifier
- View model performance metrics
- Generate predictions on dataset

### **Tab 3: Store Scenarios**
- Enrich flagged predictions with AI analysis
- Requires Gemini API key
- Store scenarios in database

### **Tab 4: Analytics**
- View prediction distributions
- Analyze high-risk scenarios
- Protocol and attack type breakdowns

---

## 🔧 Configuration

### **Sidebar Settings:**
- **Total Rows:** Dataset size (default: 10,000)
- **Spoofing %:** Percentage of spoofing attacks
- **Fuzzing %:** Percentage of fuzzing attacks
- **API Key:** Gemini API key for AI analysis

### **Detection Thresholds:**
- Spoofing: 0.3 probability threshold
- Fuzzing: 0.3 probability threshold

---

## 🧪 Testing

### **Run Test Suite:**
```bash
python test_attack_detection.py
```

### **Expected Output:**
```
🎉 ALL TESTS PASSED! The system is fully functional.
Overall: 8/8 tests passed
```

---

## 📁 Output Files

The system generates the following files in the `output/` directory:

- `simulated_attacks.csv` - Generated dataset
- `predictions.csv` - Model predictions
- `scenarios.db` - Stored scenarios with AI analysis
- `model_artifacts/detector.joblib` - Trained model
- `model_artifacts/feature_cols.json` - Feature columns

---

## 🔍 Troubleshooting

### **Common Issues:**

1. **Import Errors:**
   - Ensure virtual environment is activated
   - Check all dependencies are installed

2. **API Errors:**
   - Verify Gemini API key is valid
   - Check internet connection

3. **File Permission Errors:**
   - Ensure write permissions in output directory
   - Check disk space availability

### **Logs:**
- Check `attack_detection.log` for detailed error information
- All operations are logged with timestamps

---

## 🎯 Best Practices

1. **Start Small:** Begin with smaller datasets (1,000 rows) for testing
2. **Monitor Logs:** Check log files for any issues
3. **Backup Data:** Save important datasets and models
4. **API Limits:** Be mindful of Gemini API rate limits
5. **Regular Testing:** Run the test suite regularly

---

## 🚀 Production Deployment

The system is now **production-ready** with:
- ✅ Zero traceback errors
- ✅ Comprehensive error handling
- ✅ Full test coverage
- ✅ Production logging
- ✅ Type safety

**Ready for enterprise deployment! 🎉**
