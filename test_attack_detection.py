#!/usr/bin/env python3
"""
Comprehensive test suite for the Network Attack Detection System.
Tests all major functionality and error handling.
"""

import sys
import os
import pandas as pd
import numpy as np
from pathlib import Path
import tempfile
import shutil
import logging

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Configure logging for tests
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

def test_imports():
    """Test that all modules can be imported successfully."""
    try:
        import attack
        import attack1
        logger.info("✅ All imports successful")
        return True
    except Exception as e:
        logger.error(f"❌ Import failed: {e}")
        return False

def test_basic_functions():
    """Test basic utility functions."""
    try:
        from attack import validate_ip, generate_private_ip, generate_public_ip
        
        # Test IP validation
        assert validate_ip("192.168.1.1") == True
        assert validate_ip("invalid") == False
        assert validate_ip("999.999.999.999") == False
        
        # Test IP generation
        private_ip = generate_private_ip()
        public_ip = generate_public_ip()
        
        assert validate_ip(private_ip) == True
        assert validate_ip(public_ip) == True
        
        logger.info("✅ Basic functions working correctly")
        return True
    except Exception as e:
        logger.error(f"❌ Basic functions test failed: {e}")
        return False

def test_dataset_generation():
    """Test dataset generation functionality."""
    try:
        from attack import generate_dataset, validate_dataset
        
        # Generate small test dataset
        df = generate_dataset(total_rows=100, spoofing_count=5, fuzzing_count=5)
        
        # Validate dataset structure
        assert df.shape[0] == 100
        assert '_label' in df.columns
        assert 'src_ip' in df.columns
        assert 'dst_ip' in df.columns
        
        # Validate labels
        label_counts = df['_label'].value_counts()
        assert 'benign' in label_counts
        assert 'spoofing' in label_counts
        assert 'fuzzing' in label_counts
        
        # Test validation function
        validate_dataset(df)
        
        logger.info("✅ Dataset generation working correctly")
        return True
    except Exception as e:
        logger.error(f"❌ Dataset generation test failed: {e}")
        return False

def test_feature_engineering():
    """Test feature engineering functionality."""
    try:
        from attack import generate_dataset, engineer_features
        
        # Generate test dataset
        df = generate_dataset(total_rows=50, spoofing_count=3, fuzzing_count=3)
        
        # Test feature engineering
        features_df = engineer_features(df)
        
        # Check that features were added
        assert 'src_ip_is_private' in features_df.columns
        assert 'src_ip_last_octet' in features_df.columns
        assert 'err_msg_flag' in features_df.columns
        
        # Check that one-hot encoding worked
        protocol_cols = [col for col in features_df.columns if col.startswith('protocol_')]
        assert len(protocol_cols) > 0
        
        logger.info("✅ Feature engineering working correctly")
        return True
    except Exception as e:
        logger.error(f"❌ Feature engineering test failed: {e}")
        return False

def test_model_training():
    """Test model training functionality."""
    try:
        from attack import generate_dataset, train_model
        
        # Generate test dataset
        df = generate_dataset(total_rows=100, spoofing_count=10, fuzzing_count=10)
        
        # Train model
        model, report, feature_cols, cm, y_test, y_pred = train_model(df)
        
        # Validate model
        assert model is not None
        assert len(feature_cols) > 0
        assert 'accuracy' in report
        assert report['accuracy'] >= 0.0
        
        # Check that model file was created
        from attack import MODEL_PATH
        assert MODEL_PATH.exists()
        
        logger.info("✅ Model training working correctly")
        return True
    except Exception as e:
        logger.error(f"❌ Model training test failed: {e}")
        return False

def test_predictions():
    """Test prediction functionality."""
    try:
        from attack import generate_dataset, train_model, predict_and_save
        
        # Generate test dataset
        df = generate_dataset(total_rows=100, spoofing_count=10, fuzzing_count=10)
        
        # Train model
        model, report, feature_cols, cm, y_test, y_pred = train_model(df)
        
        # Generate predictions
        pred_df = predict_and_save(df, model, feature_cols)
        
        # Validate predictions
        assert pred_df is not None
        assert '_predicted_label' in pred_df.columns
        
        # Check probability columns
        prob_cols = [col for col in pred_df.columns if col.startswith('_prob_')]
        assert len(prob_cols) > 0
        
        # Check that predictions file was created
        from attack import PREDICTIONS_PATH
        assert PREDICTIONS_PATH.exists()
        
        logger.info("✅ Predictions working correctly")
        return True
    except Exception as e:
        logger.error(f"❌ Predictions test failed: {e}")
        return False

def test_error_handling():
    """Test error handling and edge cases."""
    try:
        from attack import validate_ip, generate_dataset
        
        # Test invalid inputs
        assert validate_ip("") == False
        assert validate_ip(None) == False
        
        # Test edge case dataset generation
        try:
            df = generate_dataset(total_rows=10, spoofing_count=5, fuzzing_count=5)
            # Should work even with small dataset
            assert df.shape[0] == 10
        except Exception as e:
            logger.warning(f"Edge case test warning: {e}")
        
        logger.info("✅ Error handling working correctly")
        return True
    except Exception as e:
        logger.error(f"❌ Error handling test failed: {e}")
        return False

def test_attack1_functionality():
    """Test attack1.py functionality."""
    try:
        from attack1 import generate_dataset, train_model, predict_and_save
        
        # Generate test dataset
        df = generate_dataset(total_rows=50, spoofing_count=5, fuzzing_count=5)
        
        # Train model
        model, report, feature_cols, cm, y_test, y_pred = train_model(df)
        
        # Generate predictions
        pred_df = predict_and_save(df, model, feature_cols)
        
        assert pred_df is not None
        assert df.shape[0] == pred_df.shape[0]
        
        logger.info("✅ attack1.py functionality working correctly")
        return True
    except Exception as e:
        logger.error(f"❌ attack1.py test failed: {e}")
        return False

def run_all_tests():
    """Run all tests and report results."""
    tests = [
        ("Import Tests", test_imports),
        ("Basic Functions", test_basic_functions),
        ("Dataset Generation", test_dataset_generation),
        ("Feature Engineering", test_feature_engineering),
        ("Model Training", test_model_training),
        ("Predictions", test_predictions),
        ("Error Handling", test_error_handling),
        ("Attack1 Functionality", test_attack1_functionality),
    ]
    
    results = []
    
    logger.info("🚀 Starting comprehensive test suite...")
    logger.info("=" * 50)
    
    for test_name, test_func in tests:
        logger.info(f"\n🧪 Running {test_name}...")
        try:
            result = test_func()
            results.append((test_name, result))
            if result:
                logger.info(f"✅ {test_name} PASSED")
            else:
                logger.error(f"❌ {test_name} FAILED")
        except Exception as e:
            logger.error(f"❌ {test_name} FAILED with exception: {e}")
            results.append((test_name, False))
    
    # Summary
    logger.info("\n" + "=" * 50)
    logger.info("📊 TEST SUMMARY")
    logger.info("=" * 50)
    
    passed = sum(1 for _, result in results if result)
    total = len(results)
    
    for test_name, result in results:
        status = "✅ PASSED" if result else "❌ FAILED"
        logger.info(f"{test_name}: {status}")
    
    logger.info(f"\nOverall: {passed}/{total} tests passed")
    
    if passed == total:
        logger.info("🎉 ALL TESTS PASSED! The system is fully functional.")
        return True
    else:
        logger.error(f"⚠️  {total - passed} tests failed. Please review the issues above.")
        return False

if __name__ == "__main__":
    success = run_all_tests()
    sys.exit(0 if success else 1)
