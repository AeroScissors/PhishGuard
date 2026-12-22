cd /home/trainer/work/scripts
P=/home/trainer/mlenv/bin/python
while pgrep -f queue2.sh >/dev/null; do sleep 10; done
$P train_candidate.py v11_xgb_d8_lr03 xgboost '{"max_depth":8,"learning_rate":0.03,"n_estimators":4000,"min_child_weight":2}'
$P train_candidate.py v11_xgb_d12_lr05 xgboost '{"max_depth":12,"learning_rate":0.05,"n_estimators":3000,"min_child_weight":4,"reg_lambda":3.0}'
$P train_candidate.py v11_xgb_d10_lr05_l5 xgboost '{"max_depth":10,"learning_rate":0.05,"n_estimators":3000,"min_child_weight":2,"reg_lambda":5.0}'
$P train_candidate.py v11_lr_c10 logistic_regression '{"C":10.0}'
