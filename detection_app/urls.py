# detection_app/urls.py
from django.urls import path
from . import views

app_name = 'detection_app'

urlpatterns = [
    path('', views.dashboard, name='dashboard'),

    # Workflow
    path('analysis/', views.analysis_selection, name='analysis_selection'),
    path('analysis/<str:data_type>/method/', views.method_selection, name='method_selection'),
    path('analysis/<str:data_type>/<str:method>/config/', views.configuration_page, name='configuration_page'),

    # Edge-IIoTset
    path('edgeiot/configure/', views.edgeiot_configuration_view, name='edgeiot_configuration'),
    path('edgeiot/convert/', views.edgeiot_convert_view, name='edgeiot_convert'),

    # Suivi
    path('progress/<int:session_id>/', views.analysis_progress, name='analysis_progress'),
    path('check-status/<int:session_id>/', views.check_analysis_status, name='check_analysis_status'),
    path('results/<int:session_id>/', views.analysis_results, name='analysis_results'),
    path('history/', views.analysis_history, name='analysis_history'),
    path('results/unswnb/<int:session_id>/', views.unswnb_results_detailed, name='unswnb_results_detailed'),
    path('results/network/<int:session_id>/', views.network_results_detailed, name='network_results_detailed'),
    path('results/edgeiot/<int:session_id>/', views.edgeiot_results_detailed, name='edgeiot_results_detailed'),

    # Agrégation
    path('results/aggregation/<int:session_id>/', views.aggregation_results, name='aggregation_results'),

    # ============================================================
    # FUSION — PAGE DE CHOIX (DOIT ÊTRE AVANT les sous-chemins)
    # ============================================================
    path('fusion/', views.fusion_home, name='fusion_home'),
    path('fusion/choose/', views.fusion_choose, name='fusion_choose'),

    # Fusion — parcours A (nos données)
    path('fusion/pretrained/', views.fusion_pretrained_config, name='fusion_pretrained_config'),
    path('fusion/pretrained/run/', views.fusion_pretrained_run, name='fusion_pretrained_run'),

    # Fusion — parcours B (autres données)
    path('fusion/custom/', views.fusion_custom_config, name='fusion_custom_config'),
    path('fusion/custom/run/', views.fusion_custom_run, name='fusion_custom_run'),

    # Résultats de fusion
    path('fusion/results/<int:session_id>/', views.fusion_results, name='fusion_results'),

    # Données
    path('data/', views.data_acquisition, name='data_acquisition'),
    path('models/', views.model_management, name='model_management'),
    path('ml-selection/', views.ml_selection, name='ml_selection'),
    path('network-capture/', views.network_capture, name='network_capture'),
    path('upload-custom/', views.upload_custom_data, name='upload_custom_data'),
    path('dataset/<int:dataset_id>/train/', views.dataset_train_model, name='dataset_train_model'),

    # Actions rapides
    path('start-ml/', views.start_ml_analysis, name='start_ml_analysis'),
    path('unswnb-train-ml/', views.unswnb_train_ml_config, name='unswnb_train_ml_config'),
    path('unswnb-train/', views.unswnb_train_redirect, name='unswnb_train_redirect'),
]