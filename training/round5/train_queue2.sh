cd /home/trainer/work/scripts
P=/home/trainer/mlenv/bin/python
$P train_candidate.py v11_lr_c1 logistic_regression '{"C":1.0}'
$P train_candidate.py v11_xgb_d6 xgboost '{"max_depth":6,"learning_rate":0.1}'
$P train_candidate.py v11_xgb_d8 xgboost '{"max_depth":8,"learning_rate":0.1}'
$P train_candidate.py v11_xgb_d10 xgboost '{"max_depth":10,"learning_rate":0.05,"min_child_weight":2}'
$P train_candidate.py v11_lgbm_l127 lightgbm '{"num_leaves":127,"learning_rate":0.05}'
$P train_candidate.py v11_lgbm_l255 lightgbm '{"num_leaves":255,"learning_rate":0.05}'
$P train_candidate.py v11_hgb_l127 hist_gradient_boosting '{"max_leaf_nodes":127,"max_iter":1500}'
$P train_candidate.py v11_rf_300_16k random_forest '{"n_estimators":300,"max_leaf_nodes":16384,"min_samples_leaf":2}'
$P train_candidate.py v11_et_300_16k extra_trees '{"n_estimators":300,"max_leaf_nodes":16384,"min_samples_leaf":2,"max_features":0.5}'
$P train_candidate.py v11_gb_400_d5 gradient_boosting '{"n_estimators":400,"max_depth":5,"learning_rate":0.1}'
