
import customtkinter as ctk
from tkinter import ttk, messagebox
from risk_analysis import (
    calculate_risk,
    analyze_risks,
    explain_protection
)

from database import (
    add_threat,
    get_threats,
    update_threat,
    delete_threat
)

from risk_analysis import (
    analyze_risks,
    explain_protection
)

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

STAGES = [
    "Model Distribution",
    "Local Training",
    "Update Transmission",
    "Aggregation"
]

class RiskAnalysisApp(ctk.CTk):

    def __init__(self):
        super().__init__()

        self.title("Federated Model - Risk Analysis")
        self.geometry("1350x850")
        self.minsize(1100, 700)

        self.configure_table_style()

        self.create_sidebar()
        self.create_dashboard()

        self.refresh_threats()

    # =========================
    # TABLE STYLE
    # =========================

    def configure_table_style(self):

        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Treeview",
            background="#252424",
            foreground="white",
            fieldbackground="#242424",
            rowheight=32,
            font=("Arial", 10),
            borderwidth=0
        )

        style.configure(
            "Treeview.Heading",
            background="#1F538D",
            foreground="white",
            font=("Arial", 10, "bold")
        )

        style.map(
            "Treeview",
            background=[("selected", "#144870")],
            foreground=[("selected", "white")]
        )

    # =========================
    # SIDEBAR
    # =========================

    def create_sidebar(self):

        self.sidebar = ctk.CTkFrame(
            self,
            width=210,
            corner_radius=0
        )

        self.sidebar.pack(
            side="left",
            fill="y"
        )

        self.sidebar.pack_propagate(False)

        ctk.CTkLabel(
            self.sidebar,
            text="RISK ANALYSIS",
            font=("Arial", 22, "bold")
        ).pack(pady=30)

        ctk.CTkButton(
            self.sidebar,
            text="Dashboard",
            command=self.refresh_threats
        ).pack(padx=15, pady=10, fill="x")

        ctk.CTkButton(
            self.sidebar,
            text="Analyze Risks",
            command=self.analyze
        ).pack(padx=15, pady=10, fill="x")

        ctk.CTkButton(
            self.sidebar,
            text="Risk Matrix",
            command=self.show_risk_matrix
        ).pack(padx=15, pady=10, fill="x")

    # =========================
    # DASHBOARD
    # =========================

    def create_dashboard(self):

        self.main_frame = ctk.CTkFrame(
            self,
            corner_radius=0
        )

        self.main_frame.pack(
            side="right",
            fill="both",
            expand=True,
            padx=20,
            pady=20
        )

        ctk.CTkLabel(
            self.main_frame,
            text="Federated Model Risk Dashboard",
            font=("Arial", 25, "bold")
        ).pack(anchor="w", pady=(5, 15))

        # Statistics

        stats_frame = ctk.CTkFrame(
            self.main_frame
        )

        stats_frame.pack(
            fill="x",
            pady=10
        )

        self.stats_labels = {}

        statistics = [
            ("Total Threats", "#34495E"),
            ("High Risk", "#922B21"),
            ("Medium Risk", "#935116"),
            ("Low Risk", "#196F3D")
        ]

        for title, color in statistics:

            card = ctk.CTkFrame(
                stats_frame,
                fg_color=color,
                corner_radius=10
            )

            card.pack(
                side="left",
                fill="x",
                expand=True,
                padx=5,
                pady=5
            )

            ctk.CTkLabel(
                card,
                text=title,
                font=("Arial", 13, "bold")
            ).pack(pady=(12, 5))

            value = ctk.CTkLabel(
                card,
                text="0",
                font=("Arial", 25, "bold")
            )

            value.pack(pady=(0, 12))

            self.stats_labels[title] = value

        self.create_form()
        self.create_filters()
        self.create_table()
        self.create_protection_panel()

    # =========================
    # ADD THREAT FORM
    # =========================

    def create_form(self):

        form = ctk.CTkFrame(
            self.main_frame
        )

        form.pack(
            fill="x",
            pady=12
        )

        ctk.CTkLabel(
            form,
            text="Threat Management",
            font=("Arial", 18, "bold")
        ).pack(pady=10)

        self.name_entry = ctk.CTkEntry(
            form,
            placeholder_text="Threat Name"
        )

        self.name_entry.pack(
            fill="x",
            padx=15,
            pady=5
        )

        self.stage_menu = ctk.CTkComboBox(
            form,
            values=STAGES
        )

        self.stage_menu.set(STAGES[0])

        self.stage_menu.pack(
            fill="x",
            padx=15,
            pady=5
        )

        self.likelihood_menu = ctk.CTkComboBox(
            form,
            values=["1", "2", "3", "4", "5"]
        )

        self.likelihood_menu.set("3")

        self.likelihood_menu.pack(
            fill="x",
            padx=15,
            pady=5
        )

        self.impact_menu = ctk.CTkComboBox(
            form,
            values=["1", "2", "3", "4", "5"]
        )

        self.impact_menu.set("3")

        self.impact_menu.pack(
            fill="x",
            padx=15,
            pady=5
        )

        self.protection_entry = ctk.CTkEntry(
            form,
            placeholder_text="Protection Measure"
        )

        self.protection_entry.pack(
            fill="x",
            padx=15,
            pady=5
        )

        buttons = ctk.CTkFrame(
            form,
            fg_color="transparent"
        )

        buttons.pack(pady=12)

        ctk.CTkButton(
            buttons,
            text="Add Threat",
            command=self.add_new_threat
        ).pack(side="left", padx=5)

        ctk.CTkButton(
            buttons,
            text="Edit Selected",
            command=self.edit_threat,
            fg_color="#B7791F",
            hover_color="#935F17"
        ).pack(side="left", padx=5)

        ctk.CTkButton(
            buttons,
            text="Delete Selected",
            command=self.remove_threat,
            fg_color="#C0392B",
            hover_color="#922B21"
        ).pack(side="left", padx=5)

        ctk.CTkButton(
            buttons,
            text="Clear Fields",
            command=self.clear_form,
            fg_color="#555555"
        ).pack(side="left", padx=5)

    # =========================
    # SEARCH AND FILTER
    # =========================

    def create_filters(self):

        frame = ctk.CTkFrame(
            self.main_frame
        )

        frame.pack(
            fill="x",
            pady=8
        )

        self.search_entry = ctk.CTkEntry(
            frame,
            placeholder_text="Search threat..."
        )

        self.search_entry.pack(
            side="left",
            padx=10,
            pady=10,
            fill="x",
            expand=True
        )

        self.search_entry.bind(
            "<KeyRelease>",
            lambda event: self.apply_filters()
        )

        self.filter_stage = ctk.CTkComboBox(
            frame,
            values=["All Stages"] + STAGES,
            command=lambda value: self.apply_filters()
        )

        self.filter_stage.set("All Stages")

        self.filter_stage.pack(
            side="left",
            padx=5
        )

        self.filter_level = ctk.CTkComboBox(
            frame,
            values=["All Levels", "High", "Medium", "Low"],
            command=lambda value: self.apply_filters()
        )

        self.filter_level.set("All Levels")

        self.filter_level.pack(
            side="left",
            padx=5
        )

        ctk.CTkButton(
            frame,
            text="Reset Filters",
            command=self.reset_filters,
            width=110
        ).pack(
            side="left",
            padx=10
        )

    # =========================
    # THREATS TABLE
    # =========================

    def create_table(self):

        table_frame = ctk.CTkFrame(
            self.main_frame
        )

        table_frame.pack(
            fill="both",
            expand=True,
            pady=8
        )

        columns = (
            "id",
            "name",
            "stage",
            "likelihood",
            "impact",
            "risk_score",
            "risk_level",
            "protection"
        )

        self.table = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings",
            selectmode="browse"
        )

        headings = {
            "id": "ID",
            "name": "Threat",
            "stage": "Stage",
            "likelihood": "Likelihood",
            "impact": "Impact",
            "risk_score": "Risk Score",
            "risk_level": "Risk Level",
            "protection": "Protection"
        }

        widths = {
            "id": 45,
            "name": 145,
            "stage": 140,
            "likelihood": 80,
            "impact": 80,
            "risk_score": 90,
            "risk_level": 90,
            "protection": 170
        }

        for column in columns:

            self.table.heading(
                column,
                text=headings[column]
            )

            self.table.column(
                column,
                width=widths[column],
                anchor="center"
            )

        self.table.tag_configure(
            "High",
            foreground="#FF7777"
        )

        self.table.tag_configure(
            "Medium",
            foreground="#F5C75E"
        )

        self.table.tag_configure(
            "Low",
            foreground="#69D69A"
        )

        scrollbar = ttk.Scrollbar(
            table_frame,
            orient="vertical",
            command=self.table.yview
        )

        self.table.configure(
            yscrollcommand=scrollbar.set
        )

        self.table.pack(
            side="left",
            fill="both",
            expand=True,
            padx=5,
            pady=5
        )

        scrollbar.pack(
            side="right",
            fill="y"
        )

        self.table.bind(
            "<<TreeviewSelect>>",
            self.select_threat
        )

    # =========================
    # PROTECTION EXPLANATION
    # =========================

    def create_protection_panel(self):

        panel = ctk.CTkFrame(
            self.main_frame
        )

        panel.pack(
            fill="x",
            pady=8
        )

        ctk.CTkLabel(
            panel,
            text="Protection Measure Explanation",
            font=("Arial", 16, "bold")
        ).pack(
            anchor="w",
            padx=12,
            pady=8
        )

        self.protection_label = ctk.CTkLabel(
            panel,
            text="Select a threat to view its protection explanation.",
            font=("Arial", 12),
            wraplength=950,
            justify="left"
        )

        self.protection_label.pack(
            anchor="w",
            padx=12,
            pady=(0, 12)
        )

    # =========================
    # SELECT THREAT
    # =========================

    def select_threat(self, event):

        selected = self.table.selection()

        if not selected:
            return

        values = self.table.item(
            selected[0],
            "values"
        )

        self.name_entry.delete(0, "end")
        self.name_entry.insert(0, values[1])

        self.stage_menu.set(values[2])
        self.likelihood_menu.set(str(values[3]))
        self.impact_menu.set(str(values[4]))

        self.protection_entry.delete(0, "end")
        self.protection_entry.insert(0, values[7])

        explanation = explain_protection(
            values[7]
        )

        self.protection_label.configure(
            text=explanation
        )

    # =========================
    # CLEAR FORM
    # =========================

    def clear_form(self):

        self.name_entry.delete(0, "end")
        self.protection_entry.delete(0, "end")

        self.stage_menu.set(STAGES[0])
        self.likelihood_menu.set("3")
        self.impact_menu.set("3")

        self.protection_label.configure(
            text="Select a threat to view its protection explanation."
        )

        for item in self.table.selection():
            self.table.selection_remove(item)

    # =========================
    # VALIDATE INPUT
    # =========================

    def get_form_data(self):

        name = self.name_entry.get().strip()
        stage = self.stage_menu.get()
        protection = self.protection_entry.get().strip()

        try:
            likelihood = int(self.likelihood_menu.get())
            impact = int(self.impact_menu.get())

            if not name or not protection:
                raise ValueError

            if stage not in STAGES:
                raise ValueError

            if not (1 <= likelihood <= 5):
                raise ValueError

            if not (1 <= impact <= 5):
                raise ValueError

        except ValueError:

            messagebox.showerror(
                "Invalid Data",
                "Complete all fields and use Likelihood and Impact from 1 to 5."
            )

            return None

        return (
            name,
            stage,
            likelihood,
            impact,
            protection
        )

    # =========================
    # CREATE
    # =========================

    def add_new_threat(self):

        data = self.get_form_data()

        if data is None:
            return

        success = add_threat(*data)

        if success:

            messagebox.showinfo(
                "Success",
                "Threat added successfully!"
            )

            self.clear_form()
            self.refresh_threats()

        else:

            messagebox.showerror(
                "Error",
                "Could not add threat."
            )

    # =========================
    # UPDATE
    # =========================

    def edit_threat(self):

        selected = self.table.selection()

        if not selected:

            messagebox.showwarning(
                "Selection Required",
                "Select a threat first."
            )

            return

        data = self.get_form_data()

        if data is None:
            return

        values = self.table.item(
            selected[0],
            "values"
        )

        threat_id = int(values[0])

        success = update_threat(
            threat_id,
            *data
        )

        if success:

            messagebox.showinfo(
                "Success",
                "Threat updated successfully!"
            )

            self.clear_form()
            self.refresh_threats()

        else:

            messagebox.showerror(
                "Error",
                "Update failed."
            )

    # =========================
    # DELETE
    # =========================

    def remove_threat(self):

        selected = self.table.selection()

        if not selected:

            messagebox.showwarning(
                "Selection Required",
                "Select a threat first."
            )

            return

        values = self.table.item(
            selected[0],
            "values"
        )

        threat_id = int(values[0])

        confirm = messagebox.askyesno(
            "Confirm Delete",
            f"Delete threat: {values[1]}?"
        )

        if not confirm:
            return

        success = delete_threat(threat_id)

        if success:

            messagebox.showinfo(
                "Success",
                "Threat deleted successfully!"
            )

            self.clear_form()
            self.refresh_threats()

        else:

            messagebox.showerror(
                "Error",
                "Delete failed."
            )

    # =========================
    # STATISTICS
    # =========================

    def update_statistics(self, threats):

        results = analyze_risks(threats)

        counts = {
            "Total Threats": len(results),
            "High Risk": 0,
            "Medium Risk": 0,
            "Low Risk": 0
        }

        for threat in results:

            level = threat["risk_level"]

            counts[level + " Risk"] += 1

        for title, value in counts.items():

            self.stats_labels[title].configure(
                text=str(value)
            )

    # =========================
    # DISPLAY TABLE
    # =========================

    def display_threats(self, threats):

        for item in self.table.get_children():
            self.table.delete(item)

        for threat in threats:

            self.table.insert(
                "",
                "end",
                values=(
                    threat["id"],
                    threat["name"],
                    threat["stage"],
                    threat["likelihood"],
                    threat["impact"],
                    threat["risk_score"],
                    threat["risk_level"],
                    threat["protection"]
                ),
                tags=(threat["risk_level"],)
            )

    # =========================
    # REFRESH
    # =========================

    def refresh_threats(self):

        threats = get_threats()

        results = analyze_risks(threats)

        self.all_threats = results

        self.update_statistics(threats)

        self.display_threats(results)

    # =========================
    # SEARCH AND FILTER
    # =========================

    def apply_filters(self):

        query = self.search_entry.get().strip().lower()

        stage = self.filter_stage.get()
        level = self.filter_level.get()

        filtered = []

        for threat in self.all_threats:

            if query not in threat["name"].lower():
                continue

            if stage != "All Stages":
                if threat["stage"] != stage:
                    continue

            if level != "All Levels":
                if threat["risk_level"] != level:
                    continue

            filtered.append(threat)

        self.display_threats(filtered)

    def reset_filters(self):

        self.search_entry.delete(0, "end")

        self.filter_stage.set("All Stages")
        self.filter_level.set("All Levels")

        self.display_threats(self.all_threats)

    # =========================
    # RISK ANALYSIS
    # =========================

    def analyze(self):

        self.refresh_threats()

        messagebox.showinfo(
            "Analysis Completed",
            "Risk analysis and ranking completed successfully!"
        )

    # =========================
    # RISK MATRIX
    # =========================
    
    def show_risk_matrix(self):

        window = ctk.CTkToplevel(self)

        window.title("Risk Assessment Matrix")
        window.geometry("650x500")

        window.transient(self)

        ctk.CTkLabel(
            window,
            text="Risk Assessment Matrix",
            font=("Arial", 22, "bold")
        ).pack(pady=15)

        matrix = ctk.CTkFrame(window)

        matrix.pack(
            padx=20,
            pady=10,
            expand=True
        )

        ctk.CTkLabel(
            matrix,
            text="Impact / Likelihood",
            width=125
        ).grid(row=0, column=0, padx=3, pady=3)

        for likelihood in range(1, 6):

            ctk.CTkLabel(
                matrix,
                text=str(likelihood),
                width=75
            ).grid(
                row=0,
                column=likelihood,
                padx=3,
                pady=3
            )

        colors = {
            "Low": "#196F3D",
            "Medium": "#B9770E",
            "High": "#922B21"
        }

        for impact in range(5, 0, -1):

            row = 6 - impact

            ctk.CTkLabel(
                matrix,
                text=str(impact),
                width=75
            ).grid(
                row=row,
                column=0,
                padx=3,
                pady=3
            )

            for likelihood in range(1, 6):

                score = calculate_risk(
                    likelihood,
                    impact
                )

                level = (
                    "Low" if score <= 5
                    else "Medium" if score <= 12
                    else "High"
                )

                ctk.CTkLabel(
                    matrix,
                    text=f"{score}\n{level}",
                    width=75,
                    height=55,
                    fg_color=colors[level],
                    corner_radius=6,
                    font=("Arial", 11, "bold")
                ).grid(
                    row=row,
                    column=likelihood,
                    padx=3,
                    pady=3
                )

        ctk.CTkLabel(
            window,
            text="Risk Score = Likelihood × Impact",
            font=("Arial", 13)
        ).pack(pady=12)

def run_app():

    app = RiskAnalysisApp()
    app.mainloop()

if __name__ == "__main__":
    run_app()