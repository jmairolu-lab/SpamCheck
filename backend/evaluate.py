"""Measure the analyzer against the small, hand-written CSV sample."""
import csv
from pathlib import Path

from analyzer import analyze


def main():
    dataset = Path(__file__).with_name("test_messages.csv")
    true_positive = false_positive = false_negative = true_negative = 0
    wrong = []

    with dataset.open(newline="", encoding="utf-8") as file:
        for row in csv.DictReader(file):
            expected = row["label"].strip().lower() == "phishing"
            result = analyze(row["message"])
            predicted = result["risk"] != "Low signals"

            if expected and predicted:
                true_positive += 1
            elif expected:
                false_negative += 1
                wrong.append((row["label"], result["risk"], row["message"]))
            elif predicted:
                false_positive += 1
                wrong.append((row["label"], result["risk"], row["message"]))
            else:
                true_negative += 1

    total = true_positive + false_positive + false_negative + true_negative
    accuracy = (true_positive + true_negative) / total if total else 0
    precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 0
    recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0

    print("Messages:", total)
    print("Accuracy:  {:.1%}".format(accuracy))
    print("Precision: {:.1%}".format(precision))
    print("Recall:    {:.1%}".format(recall))
    print("F1:        {:.1%}".format(f1))
    print("Wrong predictions:")
    if not wrong:
        print("  None")
    else:
        for expected, predicted, message in wrong:
            print("  Expected {} but got {}: {}".format(expected, predicted, message))


if __name__ == "__main__":
    main()
