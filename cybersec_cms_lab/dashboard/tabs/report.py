"""Tab Reporte. Charts plotly con paleta neutra."""
import streamlit as st

from dashboard.components import severity_badge, tab_header

SEV_COLORS = {
    "CRITICAL": "#c97064",
    "HIGH":     "#c2a26a",
    "MEDIUM":   "#94a0b3",
    "LOW":      "#6a9c78",
}
ACCENT = "#adb4bd"
DIM = "#6c727d"

COMMON_LAYOUT = dict(
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="rgba(0,0,0,0)",
    font=dict(family="Inter, system-ui, sans-serif",
              color="#a8aeb8", size=12),
    margin=dict(l=20, r=20, t=50, b=30),
)


def render(ss):
    st.markdown(tab_header(
        "Reportes", "Resumen ejecutivo",
        "Visualizacion de los hallazgos."),
        unsafe_allow_html=True)

    if not ss.attack_results:
        st.info("Sin datos. Ejecuta ataques primero.")
        return

    successful = [r for r in ss.attack_results if r.success]
    critical = len([r for r in successful if r.severity == "CRITICAL"])
    high = len([r for r in successful if r.severity == "HIGH"])
    medium = len([r for r in successful if r.severity == "MEDIUM"])
    low = len([r for r in successful if r.severity == "LOW"])

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Ataques", len(ss.attack_results))
    m2.metric("Hits", len(successful))
    m3.metric("Critical", critical)
    m4.metric("High", high)

    try:
        import plotly.graph_objects as go
    except Exception as e:
        st.warning(f"Plotly no disponible: {e}")
        return

    st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
    ccol1, ccol2 = st.columns(2)

    with ccol1:
        fig = go.Figure(data=[go.Bar(
            x=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            y=[critical, high, medium, low],
            marker=dict(color=[SEV_COLORS[s] for s in
                               ("CRITICAL", "HIGH", "MEDIUM", "LOW")],
                        line=dict(width=0)),
            text=[critical, high, medium, low],
            textposition="outside",
            textfont=dict(color="#e6e8eb", size=13),
        )])
        fig.update_layout(
            title=dict(text="Hits por severidad",
                       font=dict(color="#e6e8eb", size=13), x=0.02),
            xaxis=dict(showgrid=False, color=DIM),
            yaxis=dict(gridcolor="#262c34", color=DIM),
            showlegend=False, **COMMON_LAYOUT)
        st.plotly_chart(fig, use_container_width=True)

    with ccol2:
        miss = len(ss.attack_results) - len(successful)
        fig = go.Figure(data=[go.Pie(
            labels=["Hits", "Miss"],
            values=[len(successful), miss],
            hole=.7,
            marker=dict(colors=[ACCENT, "#262c34"],
                        line=dict(color="#0d1014", width=2)),
            textfont=dict(color="#0d1014", size=12, family="Inter"),
        )])
        rate = (len(successful) / max(1, len(ss.attack_results))) * 100
        fig.add_annotation(
            text=(f"<b style='font-size:26px;color:#e6e8eb'>"
                  f"{rate:.0f}%</b><br>"
                  f"<span style='font-size:10px;color:#6c727d;"
                  f"letter-spacing:2px'>HIT RATE</span>"),
            showarrow=False)
        fig.update_layout(
            title=dict(text="Hit / miss",
                       font=dict(color="#e6e8eb", size=13), x=0.02),
            showlegend=False, **COMMON_LAYOUT)
        st.plotly_chart(fig, use_container_width=True)

    if ss.analyses:
        owasp_count = {}
        for a in ss.analyses:
            cat = (a.owasp_category or "Uncategorized")[:28]
            owasp_count[cat] = owasp_count.get(cat, 0) + 1
        cats = list(owasp_count.keys())
        vals = list(owasp_count.values())
        fig = go.Figure(data=[go.Scatterpolar(
            r=vals + [vals[0]],
            theta=cats + [cats[0]],
            fill="toself",
            line=dict(color=ACCENT, width=2),
            fillcolor="rgba(173,180,189,0.18)",
        )])
        fig.update_layout(
            polar=dict(bgcolor="rgba(0,0,0,0)",
                       radialaxis=dict(visible=True,
                                       gridcolor="#262c34", color=DIM),
                       angularaxis=dict(gridcolor="#262c34",
                                        color="#e6e8eb")),
            title=dict(text="Cobertura OWASP",
                       font=dict(color="#e6e8eb", size=13), x=0.02),
            showlegend=False, **COMMON_LAYOUT)
        st.plotly_chart(fig, use_container_width=True)

    timeline_x = list(range(len(ss.attack_results)))
    timeline_y = [r.severity for r in ss.attack_results]
    colors_t = [SEV_COLORS.get(r.severity, ACCENT)
                for r in ss.attack_results]
    symbols = ["circle" if r.success else "x" for r in ss.attack_results]
    names = [r.attack_type for r in ss.attack_results]
    fig = go.Figure(data=[go.Scatter(
        x=timeline_x, y=timeline_y, mode="markers+text",
        marker=dict(size=14, color=colors_t, symbol=symbols,
                    line=dict(width=1.5, color="#0d1014")),
        text=[f"{i+1}" for i in timeline_x],
        textposition="top center",
        textfont=dict(color=DIM, size=10),
        hovertext=names, hoverinfo="text",
    )])
    fig.update_layout(
        title=dict(text="Linea de tiempo",
                   font=dict(color="#e6e8eb", size=13), x=0.02),
        xaxis=dict(title="orden de ejecucion",
                   showgrid=False, color=DIM),
        yaxis=dict(title="severidad", categoryorder="array",
                   categoryarray=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                   gridcolor="#262c34", color=DIM),
        showlegend=False, **COMMON_LAYOUT)
    st.plotly_chart(fig, use_container_width=True)

    fig = go.Figure(data=[go.Bar(
        x=[r.attack_type[:18] for r in ss.attack_results],
        y=[r.duration_ms for r in ss.attack_results],
        marker=dict(color=colors_t, line=dict(width=0)),
        hovertext=[f"{r.duration_ms}ms · {r.request_count}req"
                   for r in ss.attack_results],
        hoverinfo="text",
    )])
    fig.update_layout(
        title=dict(text="Latencia por vector (ms)",
                   font=dict(color="#e6e8eb", size=13), x=0.02),
        xaxis=dict(showgrid=False, color=DIM, tickangle=-30),
        yaxis=dict(gridcolor="#262c34", color=DIM),
        showlegend=False, **COMMON_LAYOUT)
    st.plotly_chart(fig, use_container_width=True)

    st.markdown('<div class="divider"></div>', unsafe_allow_html=True)
    st.markdown("##### Lista de hallazgos")
    for result in successful:
        st.markdown(f"""
        <div class='card' style='display:flex;
                                  justify-content:space-between;
                                  align-items:center;'>
          <div>
            <span class='chip success'>hit</span>
            <span style='color:var(--txt);margin-left:8px;font-weight:500;'>
              {result.attack_type}
            </span>
            <span style='color:var(--txt-dim);font-size:.75rem;
                         margin-left:10px;'>
              {result.duration_ms}ms
            </span>
          </div>
          {severity_badge(result.severity)}
        </div>""", unsafe_allow_html=True)
