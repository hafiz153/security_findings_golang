package store

import (
	"context"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"secscan/pkg/models"
)

// SaveScan saves a new scan record to MongoDB
func (s *MongoStore) SaveScan(ctx context.Context, scan *models.Scan) error {
	_, err := s.scans.InsertOne(ctx, scan)
	return err
}

// GetScan retrieves a scan by scan_id
func (s *MongoStore) GetScan(ctx context.Context, scanID string) (*models.Scan, error) {
	var scan models.Scan
	filter := bson.M{"scan_id": scanID}
	err := s.scans.FindOne(ctx, filter).Decode(&scan)
	if err != nil {
		return nil, err
	}
	return &scan, nil
}

// UpdateScan updates scan fields by scan_id
func (s *MongoStore) UpdateScan(ctx context.Context, scanID string, updates map[string]interface{}) error {
	filter := bson.M{"scan_id": scanID}
	update := bson.M{"$set": updates}
	_, err := s.scans.UpdateOne(ctx, filter, update)
	return err
}

// DeleteScan deletes a scan and its findings
func (s *MongoStore) DeleteScan(ctx context.Context, scanID string) error {
	// Delete the scan
	_, err := s.scans.DeleteOne(ctx, bson.M{"scan_id": scanID})
	if err != nil {
		return err
	}

	// Delete associated findings
	_, err = s.findings.DeleteMany(ctx, bson.M{"scan_id": scanID})
	return err
}

// ListScans lists scans with pagination
func (s *MongoStore) ListScans(ctx context.Context, filter map[string]interface{}, page, limit int) ([]models.Scan, error) {
	bsonFilter := bson.M{}
	for k, v := range filter {
		bsonFilter[k] = v
	}

	opts := options.Find().
		SetSort(bson.D{{Key: "started_at", Value: -1}}).
		SetSkip(int64((page - 1) * limit)).
		SetLimit(int64(limit))

	cursor, err := s.scans.Find(ctx, bsonFilter, opts)
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	var scans []models.Scan
	if err := cursor.All(ctx, &scans); err != nil {
		return nil, err
	}
	return scans, nil
}

// SaveFindings saves multiple findings in bulk
func (s *MongoStore) SaveFindings(ctx context.Context, findings []models.Finding) error {
	if len(findings) == 0 {
		return nil
	}

	docs := make([]interface{}, len(findings))
	for i, f := range findings {
		docs[i] = f
	}

	_, err := s.findings.InsertMany(ctx, docs)
	return err
}

// GetFinding retrieves a finding by finding_id
func (s *MongoStore) GetFinding(ctx context.Context, findingID string) (*models.Finding, error) {
	var finding models.Finding
	filter := bson.M{"finding_id": findingID}
	err := s.findings.FindOne(ctx, filter).Decode(&finding)
	if err != nil {
		return nil, err
	}
	return &finding, nil
}

// QueryFindings queries findings with filters and pagination
func (s *MongoStore) QueryFindings(ctx context.Context, filter models.FindingFilter) ([]models.Finding, error) {
	bsonFilter := getFindingFilter(filter)

	opts := options.Find().
		SetSort(getSortOption(filter.Sort)).
		SetSkip(int64((filter.Page - 1) * filter.Limit)).
		SetLimit(int64(filter.Limit))

	cursor, err := s.findings.Find(ctx, bsonFilter, opts)
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	var findings []models.Finding
	if err := cursor.All(ctx, &findings); err != nil {
		return nil, err
	}
	return findings, nil
}

// UpdateFindingStatus updates the status of a finding
func (s *MongoStore) UpdateFindingStatus(ctx context.Context, id string, status string) error {
	filter := bson.M{"finding_id": id}
	update := bson.M{"$set": bson.M{"metadata.status": status}}
	_, err := s.findings.UpdateOne(ctx, filter, update)
	return err
}

// GetFindingsStats returns aggregate statistics for findings
func (s *MongoStore) GetFindingsStats(ctx context.Context) (map[string]int, error) {
	pipeline := mongo.Pipeline{
		{{"$group", bson.D{
			{Key: "_id", Value: bson.D{
				{Key: "scanner", Value: "$scanner"},
				{Key: "severity", Value: "$severity"},
			}},
			{Key: "count", Value: bson.D{{Key: "$sum", Value: 1}}},
		}}},
	}

	cursor, err := s.findings.Aggregate(ctx, pipeline)
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	stats := make(map[string]int)
	var results []bson.M
	if err := cursor.All(ctx, &results); err != nil {
		return nil, err
	}

	for _, r := range results {
		key := r["_id"].(bson.D)
		scanner := key[0].Value.(string)
		severity := key[1].Value.(string)
		count := r["count"].(int32)
		stats[scanner+"_"+severity] = int(count)
	}

	return stats, nil
}

// SaveRule saves a rule to MongoDB
func (s *MongoStore) SaveRule(ctx context.Context, rule *models.Rule) error {
	filter := bson.M{"rule_id": rule.RuleID}
	update := bson.M{"$set": rule}
	opts := options.Update().SetUpsert(true)
	_, err := s.rules.UpdateOne(ctx, filter, update, opts)
	return err
}

// GetRule retrieves a rule by rule_id
func (s *MongoStore) GetRule(ctx context.Context, ruleID string) (*models.Rule, error) {
	var rule models.Rule
	filter := bson.M{"rule_id": ruleID}
	err := s.rules.FindOne(ctx, filter).Decode(&rule)
	if err != nil {
		return nil, err
	}
	return &rule, nil
}

// ListRules lists rules with optional filters
func (s *MongoStore) ListRules(ctx context.Context, filter map[string]interface{}) ([]models.Rule, error) {
	bsonFilter := bson.M{}
	for k, v := range filter {
		bsonFilter[k] = v
	}

	cursor, err := s.rules.Find(ctx, bsonFilter)
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	var rules []models.Rule
	if err := cursor.All(ctx, &rules); err != nil {
		return nil, err
	}
	return rules, nil
}

// UpdateRule updates a rule by rule_id
func (s *MongoStore) UpdateRule(ctx context.Context, ruleID string, updates map[string]interface{}) error {
	filter := bson.M{"rule_id": ruleID}
	update := bson.M{"$set": updates}
	_, err := s.rules.UpdateOne(ctx, filter, update)
	return err
}

// getSortOption converts sort string to mongo sort option
func getSortOption(sort string) bson.D {
	if sort == "" {
		return bson.D{{Key: "severity", Value: -1}}
	}
	// Parse sort string like "-severity" for descending
	if sort[0] == '-' {
		return bson.D{{Key: sort[1:], Value: -1}}
	}
	return bson.D{{Key: sort, Value: 1}}
}
