cd /home/trainer/work/scripts
P=/home/trainer/mlenv/bin/python
$P train_candidate.py lr_c1 logistic_regression '{"C":1.0}'
$P train_candidate.py lr_c01 logistic_regression '{"C":0.1}'
$P train_candidate.py xgb_d6 xgboost '{"max_depth":6,"learning_rate":0.05}'
$P train_candidate.py lgbm_l63 lightgbm '{"num_leaves":63}'
$P train_candidate.py hgb_l63 hist_gradient_boosting '{"max_leaf_nodes":63}'
$P train_candidate.py rf_200_4096 random_forest '{"n_estimators":200,"max_leaf_nodes":4096}'
$P train_candidate.py et_200_4096 extra_trees '{"n_estimators":200,"max_leaf_nodes":4096}'
