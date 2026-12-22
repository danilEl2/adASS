# Рисунки гл. 1–3 (объект / UML / ERD / сетевой график)

| Рисунок | Файл PNG | Источник | Раздел |
| --- | --- | --- | --- |
| 1 Оргструктура | `png/fig_1_1_org_structure.png` | `Analiticheskaya_chast.docx` (08.12.26) | п. 1.7 |
| 2 Модель эксплуатации сети | `png/fig_1_2_network_ops_model.png` | `Model_upravlenia_….png` | п. 1.7 |
| 3 NGN / UA5000 | `png/fig_1_3_ngn_ua5000.png` | `Skhema_NGN_UA5000.pdf` | п. 1.7 |
| 1а АТС-45/46 | `png/fig_1_a_ats45.png` | `Shema45.pdf` | п. 1.7 |
| 1б МСС | `png/fig_1_b_mss.png` | `Skhema_MSS.pdf` | п. 1.7 |
| 2.1 Метод | `png/fig_2_1_method.png` | `puml/fig_2_1_method.puml` | п. 2.3 |
| 2.2 Алгоритм | `png/fig_2_2_algorithm.png` | `input/vkr/Konstruktorskaya_chast.docx` | п. 2.3 |
| 2.3 Граф сценария | `png/fig_2_3_graph.png` | `input/vkr/Konstruktorskaya_chast.docx` | п. 2.3 |
| 2.4 Прореживание | `png/fig_2_4_prune.png` | `input/vkr/Konstruktorskaya_chast.docx` | п. 2.3 |
| 2.5 Архитектура | `png/fig_2_5_architecture.png` | `puml/fig_2_5_architecture.puml` (DesktopUI/PySide6) | п. 2.4 |
| 2.6 Дерево `work/prototype` | `png/fig_2_5a_prototype_tree.png` | `codes/scripts/render_prototype_tree.py` | п. 2.4 |
| 2.7 ERD | `png/fig_2_6_erd.png` | `puml/fig_2_6_erd.puml` | п. 2.5 |
| 2.8 Use Case | `png/fig_2_7_usecase.png` | `puml/fig_2_7_usecase.puml` | п. 2.6 |
| 2.8а Окно входа | `png/fig_2_7a_auth.png` | `puml/fig_2_7a_auth.puml` | п. 2.6 |
| 2.9 Classes | `png/fig_2_8_classes.png` | `puml/fig_2_8_classes.puml` | п. 2.6 |
| 2.10 Components | `png/fig_2_9_components.png` | `puml/fig_2_9_components.puml` | п. 2.6 |
| 2.11 Sequence | `png/fig_2_10_sequence.png` | `puml/fig_2_10_sequence.puml` | п. 2.6 |
| 2.12 UI загрузка, исходный вид | `png/fig_2_12_ui_load_empty.png` | скрин GUI `gui-screenshots/00_zagruzka_before_load.png` | п. 2.7 |
| 2.13 UI загрузка, завершение | `png/fig_2_11_ui_load.png` | скрин GUI `gui-screenshots/01_zagruzka.png` | п. 2.7 |
| 2.14 UI сопоставление | `png/fig_2_12_ui_threats.png` | скрин GUI `gui-screenshots/02_sopostavlenie.png` | п. 2.7 |
| 2.15 UI отчёты | `png/fig_2_13_ui_reports.png` | скрин GUI `gui-screenshots/03_otchety.png` | п. 2.7 |
| 2.16 UI граф | `png/fig_2_14_ui_graph.png` | скрин GUI `gui-screenshots/04_graf.png` | п. 2.7 |
| 2.17 Мониторинг | `png/fig_2_15_monitoring.png` | `puml/fig_2_15_monitoring.puml` | п. 2.9 |
| 3.1 Граф демо TF-IDF | `png/fig_3_1_graph_tfidf_demo.png` | `scenario.graphml` прогона `pravocka_2026-12-22_tfidf_demo` | п. 3.2 |
| 3.2 Граф демо SBERT | `png/fig_3_2_graph_sbert_demo.png` | `scenario.graphml` прогона `pravocka_2026-12-22b_sbert_demo` | п. 3.2 |
| 3.3 Граф расширенный TF-IDF | `png/fig_3_3_graph_tfidf_ext.png` | `scenario.graphml` прогона `pravocka_2026-12-22_tfidf_ext` | п. 3.3 |
| 3.4 Граф расширенный SBERT | `png/fig_3_4_graph_sbert_ext.png` | `scenario.graphml` прогона `pravocka_2026-12-22b_sbert_ext` | п. 3.3 |
| 3.5 Сетевой график | `png/fig_3_1_network.png` | `puml/fig_3_1_network.puml` | п. 3.5 |

## Пересборка PNG

Нужны Java 8+ и [PlantUML](https://plantuml.com/) jar (локально, не в git):

```powershell
$jar = "$env:TEMP\plantuml.jar"
# при отсутствии: скачать plantuml-*.jar → $jar
java -jar $jar -tpng -charset UTF-8 -o "$PWD\png" "$PWD\puml\*.puml"
```

Или: `python codes/scripts/render_figures.py`.

Оформление «в едином стиле Visio» при сдаче — по желанию перенести содержимое в Visio/draw.io; PNG уже соответствуют описаниям в `localdocs/`.
