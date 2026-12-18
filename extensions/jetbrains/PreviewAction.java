package agentguard;

import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.project.DumbAwareAction;
import javax.swing.*;

public final class PreviewAction extends DumbAwareAction {
    @Override
    public void actionPerformed(AnActionEvent event) {
        var project = event.getProject();
        if (project == null || project.getBasePath() == null) return;
        var root = project.getBasePath();
        var id = JOptionPane.showInputDialog(null, "Checkpoint number (leave blank for history)",
                "AgentGuard · Read-only preview", JOptionPane.QUESTION_MESSAGE);
        if (id == null) return;
        var app = ApplicationManager.getApplication();
        app.executeOnPooledThread(() -> {
            String result;
            try {
                result = Preview.read(root, id.trim());
            } catch (Exception error) {
                result = "Preview unavailable. " + error.getMessage();
            }
            String text = result;
            app.invokeLater(() -> {
                if (project.isDisposed()) return;
                var output = new JTextArea(text, 22, 82);
                output.setEditable(false);
                output.setCaretPosition(0);
                JOptionPane.showMessageDialog(null, new JScrollPane(output),
                        "AgentGuard · " + root, JOptionPane.PLAIN_MESSAGE);
            });
        });
    }
}
