# detection_app/context_processors.py

def workflow_context(request):
    """Ajoute des variables de contexte pour le workflow"""
    
    # Pages qui font partie du workflow
    workflow_pages = [
        'analysis_selection',
        'data_selection',
        'ml_training',
        'network_analysis',
        'expert_analysis',
        'ml_selection',
        'network_capture'
    ]
    
    # Pages pour chaque étape
    workflow_step_2 = ['data_selection']
    workflow_step_3 = ['ml_training', 'network_analysis', 'expert_analysis', 'ml_selection', 'network_capture']
    
    return {
        'workflow_pages': workflow_pages,
        'workflow_step_2': workflow_step_2,
        'workflow_step_3': workflow_step_3,
    }