# detection_app/edgeiot_matrix_generator.py
import numpy as np
from sklearn.metrics import confusion_matrix
import plotly.figure_factory as ff
import plotly.graph_objects as go

class EdgeIoTMatrixGenerator:
    
    @staticmethod
    def generate_all_matrices(y_true, y_pred_ml, y_pred_zeek, class_labels):
        """Génère toutes les matrices de confusion"""
        matrices = {}
        
        # Matrices d'erreur
        matrices['ml_error'] = EdgeIoTMatrixGenerator._create_confusion_matrix(
            y_true, y_pred_ml, "ML Stacking - Matrice d'erreur", class_labels)
        matrices['zeek_error'] = EdgeIoTMatrixGenerator._create_confusion_matrix(
            y_true, y_pred_zeek, "Zeek IDS - Matrice d'erreur", class_labels)
        
        # Matrices de comparaison
        matrices['ml_zeek_comparison'] = EdgeIoTMatrixGenerator._create_comparison_matrix(
            y_pred_ml, y_pred_zeek, "ML vs Zeek - Comparaison", class_labels)
        
        # Matrices de cohérence
        matrices['ml_zeek_consistency'] = EdgeIoTMatrixGenerator._create_consistency_matrix(
            y_true, y_pred_ml, y_pred_zeek, "ML vs Zeek - Cohérence", class_labels)
        
        return matrices
    
    @staticmethod
    def _create_confusion_matrix(y_true, y_pred, title, labels):
        cm = confusion_matrix(y_true, y_pred)
        cm_percent = np.nan_to_num(cm.astype('float') / cm.sum(axis=1)[:, np.newaxis] * 100)
        
        fig = ff.create_annotated_heatmap(
            z=cm_percent, x=labels, y=labels, colorscale='Viridis',
            annotation_text=[[f'{val:.1f}%' if val > 0 else '' for val in row] for row in cm_percent],
            showscale=True)
        fig.update_layout(title=title, xaxis_title="Prédiction", yaxis_title="Vérité terrain", height=500, width=600)
        return fig.to_html(full_html=False)
    
    @staticmethod
    def _create_comparison_matrix(y1, y2, title, labels):
        n = len(labels)
        cm = np.zeros((n, n), dtype=int)
        for i in range(len(y1)): cm[y1[i], y2[i]] += 1
        cm_percent = np.nan_to_num(cm.astype('float') / cm.sum(axis=1)[:, np.newaxis] * 100)
        
        fig = ff.create_annotated_heatmap(
            z=cm_percent, x=labels, y=labels, colorscale='Blues',
            annotation_text=[[f'{val:.1f}%' for val in row] for row in cm_percent],
            showscale=True)
        fig.update_layout(title=title, xaxis_title="Méthode 2", yaxis_title="Méthode 1", height=500, width=600)
        return fig.to_html(full_html=False)
    
    @staticmethod
    def _create_consistency_matrix(y_true, y1, y2, title, labels):
        n = len(labels)
        cm = np.zeros((n, 2), dtype=int)
        for i in range(len(y_true)):
            idx = y_true[i]
            cm[idx, 0] += 1 if y1[i] == y2[i] else 0
            cm[idx, 1] += 1 if y1[i] != y2[i] else 0
        cm_percent = np.nan_to_num(cm.astype('float') / cm.sum(axis=1)[:, np.newaxis] * 100)
        
        fig = go.Figure(data=[
            go.Bar(name='Accord', x=labels, y=cm_percent[:, 0], marker_color='green'),
            go.Bar(name='Désaccord', x=labels, y=cm_percent[:, 1], marker_color='red')
        ])
        fig.update_layout(title=title, xaxis_title="Classe réelle", yaxis_title="Pourcentage (%)", barmode='stack', height=400, width=700)
        return fig.to_html(full_html=False)